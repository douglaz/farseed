import {connectionProblem} from './ui/pairing.js';
import {diagnose} from './ui/diagnostics.js';
import {createProvider, providerFields, providerSettings} from './ui/provider.js';
import {createWorkspace, creditInvoicePending, creditUsdPerSat, estimatedUsd, orderStepText, passStamp, readySizes, customSizeProblem} from './ui/workspace.js';
import {awaitsDecision, checkedText, recipes, givesHermesKey, standardSetup, unsupportedText, unsupportedTools} from './ui/recipes.js';
import {createConversation} from './ui/voice.js';

// Fixed publisher locator (CHN-19 amendment), supplied when the web bundle is built.
const publisherRelay = null;

// The page sends passphrase and re-entry bytes once and clears fields immediately. The only
// mnemonic display is the dedicated seed-backup ceremony; lock removes its words and inputs.
// Begin module loading before page setup or deployment-default reads.
const firstWorker = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
const $ = (id) => document.getElementById(`tau-${id}`);
const status = $('status');
const show = (state, text) => {
  status.dataset.state = state === 'ready' ? 'harness-ready' : state;
  status.textContent = text;
  if (state === 'ready') {
    $('harness-details').hidden = false;
    $('harness-details').open = false;
    $('harness-details').append(status);
  } else {
    $('store').before(status);
    $('harness-details').hidden = true;
  }
};

// One same-directory object is validated before any value is applied.
const defaultsFields = ['provider_origin', 'relay_url', 'chat_endpoint', 'model', 'topup_sat'];
const defaultsInputs = ['provider-origin', 'provider-relay', 'poc-relay', 'poc-endpoint', 'poc-model', 'credit-amount'];
const defaultsEdited = new Set();
for (const id of defaultsInputs) $(id).addEventListener('input', () => defaultsEdited.add(id));
const defaultsProblem = value => {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return 'Use a single JSON object.';
  const missing = defaultsFields.filter(field => !Object.hasOwn(value, field));
  if (missing.length) return `Add the required fields: ${missing.join(', ')}.`;
  if (Object.keys(value).some(field => field !== 'relay_key' && field !== 'provisiond_origin' && !providerFields.includes(field) && !defaultsFields.includes(field))) {
    return `Remove unrecognized fields. The supported fields are ${defaultsFields.join(', ')} and optional relay_key and provisiond fields.`;
  }
  const ipv4 = host => host.split('.').length === 4 && host.split('.').every(p => /^(0|[1-9][0-9]{0,2})$/.test(p) && Number(p) <= 255);
  const dns = host => host.length > 0 && host.length <= 253 && host.split('.').every(p =>
    p.length <= 63 && /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(p));
  const url = (text, kind) => {
    const prefix = kind === 'relay' ? 'wss://' : 'https://';
    if (typeof text !== 'string' || !text.startsWith(prefix) || text.length > (kind === 'provider' ? 320 : 2048) || /[^\x21-\x7e]|[\\?@#%]/.test(text)) return false;
    const rest = text.slice(prefix.length), slash = rest.indexOf('/');
    const authority = slash < 0 ? rest : rest.slice(0, slash), path = slash < 0 ? '' : rest.slice(slash);
    let host, port;
    if (kind === 'provider' && authority.startsWith('[')) {
      const match = authority.match(/^(\[[0-9a-fA-F:.]+\])(?::([0-9]+))?$/);
      if (!match) return false;
      [, host, port] = match;
    } else {
      const match = authority.match(/^([^:]+)(?::([0-9]+))?$/);
      if (!match) return false;
      [, host, port] = match;
      const name = kind === 'provider' ? host.replace(/\.$/, '') : host;
      if (!dns(name)) return false;
      if (kind === 'provider') {
        const last = name.split('.').at(-1).toLowerCase();
        if ((/^[0-9]+$/.test(last) || /^0x[0-9a-f]*$/.test(last)) && (!ipv4(host) || host !== name)) return false;
      } else if (kind === 'chat' && (name.split('.').some(p => p.toLowerCase().startsWith('xn--')) || (!ipv4(name) && !/^[A-Za-z]/.test(name.split('.').at(-1))))) return false;
    }
    if (port !== undefined && (Number(port) > 65535 || (kind !== 'provider' && Number(port) === 0))) return false;
    if (kind === 'provider' && path !== '' && path !== '/') return false;
    if (kind === 'relay' && (!path.endsWith('/') || path.split('/').some(p => p === '.' || p === '..' || !/^[A-Za-z0-9_.-]*$/.test(p)))) return false;
    if (kind === 'chat' && !/^[A-Za-z0-9/\-._~!$&'()*+,;=:]*$/.test(path)) return false;
    try { return new URL(text).protocol === (kind === 'relay' ? 'wss:' : 'https:'); } catch { return false; }
  };
  if (!url(value.provider_origin, 'provider')) return 'provider_origin: enter the provider’s HTTPS origin without a path or credentials.';
  if (Object.hasOwn(value, 'provisiond_origin') && !url(value.provisiond_origin, 'provider')) return 'provisiond_origin: enter an HTTPS origin without a path or credentials.';
  if (!url(value.relay_url, 'relay')) return 'relay_url: enter the public wss:// address, ending in a slash.';
  if (!url(value.chat_endpoint, 'chat')) return 'chat_endpoint: enter the full HTTPS chat completions URL without credentials, query or fragment.';
  if (typeof value.model !== 'string' || value.model.trim() !== value.model || !/^[A-Za-z0-9._/:\-]{1,128}$/.test(value.model)) {
    return 'model: enter the endpoint’s model ID, using 1–128 letters, digits, dots, underscores, slashes, colons or hyphens.';
  }
  if (!Number.isInteger(value.topup_sat) || value.topup_sat < 100 || value.topup_sat > 5000) {
    return 'topup_sat: enter a whole number from 100 to 5000.';
  }
};
const validRelayKey = key => typeof key === 'string' && /^[0-9a-f]{64}$/.test(key) &&
  BigInt('0x' + key) > 0n && BigInt('0x' + key) < 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const defaultsNotice = detail => { $('defaults-status').textContent = `poc-defaults.json: ${detail}`; };
// Whether the last read of the deployment defaults failed: a slow or lost connection, not a choice.
let defaultsFailed = false;
let defaultsMissing = false;
const loadDefaults = async () => {
  defaultsMissing = false;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  const refuse = (detail, retry = false) => {
    defaultsFailed = retry;
    defaultsNotice(detail);
    return {provider_origin: null, relay_key: null};
  };
  try {
    const response = await fetch(new URL('poc-defaults.json', location.href), {credentials: 'omit', cache: 'no-store', redirect: 'error', signal: controller.signal});
    if (response.status === 404) {
      defaultsMissing = true;
      return refuse('File missing. To enable renting and prepaid credit, place it beside the app.');
    }
    if (!response.ok || new URL(response.url).origin !== location.origin) {
      return refuse('The settings could not be read. Serve the file from the app’s HTTPS origin and try again.', true);
    }
    const reader = response.body.getReader();
    const chunks = []; let size = 0;
    while (true) {
      const {done, value} = await reader.read(); if (done) break;
      size += value.byteLength;
      if (size > 16384) {
        controller.abort();
        return refuse('The file exceeds 16 KiB. Keep only the documented settings.');
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    let value;
    try {
      value = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes));
    } catch {
      return refuse('Correct the file to valid UTF-8 JSON.');
    }
    const problem = defaultsProblem(value);
    if (problem) return refuse(problem);
    defaultsFailed = false;
    const relayKey = validRelayKey(value.relay_key) ? value.relay_key : null;
    const rental = providerSettings(value);
    return {rental, provider_origin: value.provider_origin, relay_key: relayKey, invalidRelayKey: Object.hasOwn(value, 'relay_key') && !relayKey,
      fields: {...Object.fromEntries(defaultsFields.map(field => [field, value[field]])), provisiond_origin: rental?.origin}};
  } catch {
    return refuse('The settings did not arrive. Check the connection and try again.', true);
  } finally { clearTimeout(timer); }
};
let defaultsPublished = false;
let providerConfigured = false;
let deploymentRelay;
let deploymentUsesRelayKey = false;
const publishDefaults = (material, accepted) => {
  if (defaultsPublished || !material.fields) return;
  defaultsPublished = true;
  if (!accepted) {
    defaultsNotice('The worker refused the settings. Check the public fields and use a separate key for relay_key.');
    return;
  }
  providerConfigured = true;
  deploymentRelay = material.fields.relay_url;
  deploymentUsesRelayKey = Boolean(material.relay_key);
  if ((deploymentUsesRelayKey || !publisherRelay) && passMode() === 'publisher') $('pass-mode').value = 'manual';
  for (const [id, field] of [['provider-origin', 'provider_origin'], ['provider-relay', 'relay_url'], ['poc-endpoint', 'chat_endpoint'], ['poc-model', 'model'], ['credit-amount', 'topup_sat']]) {
    if ($(id) && !defaultsEdited.has(id) && !providerReviewToken) $(id).value = material.fields[field];
  }
  workspace.setDefaultRelay(deploymentRelay);
  rental.configure(material.rental);
  updateInferenceFacts();
  updateCreditAmount(renderedReport?.credit);
  $('defaults-status').textContent = material.invalidRelayKey
    ? 'Deployment defaults loaded. poc-defaults.json relay_key was refused. Replace it with a valid relay key or remove it and enroll manually.'
    : 'Deployment defaults loaded. Public fields remain editable; review and approval use the displayed values.';
};
let defaultsReady = loadDefaults();

const texts = {
  starting: 'Opening the local store…',
  working: 'Working…',
  'in-use': 'Farseed may be open in another tab or window of this browser. If it is, use that one or close it. Otherwise wait a moment: this page carries on by itself.',
  none: 'There is no local store yet.',
  locked: 'Your vault is locked.',
  locking: 'Locking: waiting for the worker to finish any begun write and clear working secrets…',
  unlocked: 'The local store is unlocked.',
  lost: 'The app worker stopped. Your saved vault data stays in this browser. Press Retry to reopen it locked.',
  refused: 'This browser refused access to local storage.',
};
const clearWords = () => $('seed-backup-words-slot').replaceChildren();
const el = id => document.getElementById(id);
// `Seed::import` is strict (`STA-22a`): the page folds ASCII case and whitespace before it sends words.
const normalizeWords = text => text.replace(/[A-Z]/g, letter => letter.toLowerCase()).trim().split(/\s+/).join(' ');
const selectWord = (field, position) => {
  const words = field.value.split(' ');
  if (!(position >= 1 && position <= words.length)) return;
  const start = words.slice(0, position - 1).join(' ').length + (position > 1 ? 1 : 0);
  field.focus();
  field.setSelectionRange(start, start + words[position - 1].length);
};
const WRONG_PASSPHRASE = 'wrong passphrase, or the store was modified';
// The line a fresh locked worker shows after a wrong passphrase, and the typed words a failed
// re-entry gives back to its field.
let unlockNotice = '';
let reentryDraft = '';
let reentryMiss = '';
let vaultMode = 'create';
// "Restore an existing vault" pressed on the welcome, before the engine could report that there is none.
let restoreWanted = false;
// Show and Hide change only how the field draws: its name, autocomplete and value stay.
const setReveal = (button, shown) => {
  const input = el(button.dataset.reveal);
  input.type = shown ? 'text' : 'password';
  button.setAttribute('aria-pressed', String(shown));
  button.textContent = shown ? 'Hide' : 'Show';
  button.setAttribute('aria-label', `${shown ? 'Hide' : 'Show'} ${input.id === 'tau-confirm' ? 'confirmation' : 'passphrase'}`);
};
function hidePassphrases() {
  for (const button of document.querySelectorAll('button[data-reveal]')) setReveal(button, false);
}
// Starting over is two presses, both the operator's own: an unlock refusal never erases (ADR-0072).
function resetForgot() {
  el('m10-forgot').open = false;
  el('m10-start-over').hidden = false;
  el('m10-erase-confirm').hidden = true;
  el('m10-erase').disabled = false;
  el('m10-erase-status').textContent = '';
}
// The exported list is drawn only on request and cleared with the vault.
function clearServerList() {
  el('m10-export-result').hidden = true;
  el('m10-export-code').value = '';
  el('m10-export-summary').replaceChildren();
  el('m10-export-status').textContent = '';
}
let redisplay = false;
let ceremony = false;
let suspended = false;
const unlockNow = performance.now.bind(performance);
let unlockPageMarks = null;
const goalOutcomes = new Map();
const creditGoalDrafts = new Map();
// A chat request's edits before Start, by machine: {request, text}.
const requestDrafts = new Map();
const creditTemplateDrafts = new Map();
const goalTemplateDrafts = new Map();
const setupDrafts = new Map();
const startDrafts = new Map();
const taskLimitDrafts = new Map();
let pocKeyRefusal = '';
let pocKeySubmission = null;
const renderPocKeyStatus = store => {
  $('poc-key-status').textContent = pocKeySubmission === 'submitting' ? 'Setting key…'
    : pocKeySubmission === 'waiting' ? 'Key retained in worker memory. Waiting for task recovery before applying it automatically.'
    : pocKeySubmission === 'rejected' ? 'The key was not set: see the message above, then enter the key again.'
    : store.poc_configuration?.key_set === true ? 'Key set.'
    : store.poc_configuration?.key_set === false ? 'Key unset.' : 'Key status unavailable.';
};
const snapshotWorker = () => {
  const current = worker;
  const generation = current?.generation;
  return { postMessage: (data, transfer) => current?.sendAt ? current.sendAt(data, transfer, generation) : current?.postMessage(data, transfer) };
};
const readinessWait = store => ({starting:'The provider is starting the machine.',published_key:'The machine’s published host key has not appeared yet.',address:'Waiting for one allocated IPv4 address.',refused:`The machine check could not finish. ${store.page_error_step === 'machine' && store.error ? `Reason: ${shortLine(store.error, 160)}` : 'No reason is available. Refresh to check again.'}`,ready:'Saving the machine for setup.',checking:'Checking whether the machine is ready.'}[store.readiness?.kind ?? 'checking'] ?? 'The machine’s status is unavailable.');
// A server on a paid pass needs nothing from a relay operator: its key is the pass.
const onRelayPass = (store, relay) => Boolean(store.provider_configuration?.paid_relay) && store.provider_configuration.paid_relay === relay;
const relayPassGuidance = 'Your relay pass covers this server. There is no key to send to a relay operator.';
const localTime = value => {
  const date = new Date(value);
  return date.toDateString() === new Date().toDateString()
    ? date.toLocaleTimeString(undefined, {hour: '2-digit', minute: '2-digit', hourCycle: 'h23'})
    : date.toLocaleString(undefined, {dateStyle: 'short', timeStyle: 'short'});
};
const stepNames = ['store', 'credit', 'machine', 'task'];
const foldChoices = new Map();
const rawFoldChoices = new Map();
let previousStep;
for (const name of stepNames) {
  const fold = $(`step-${name}-fold`);
  fold.querySelector('summary').addEventListener('click', () => foldChoices.set(name, !fold.open));
}
const startDisclosure = parent => {
  const disclosure = document.createElement('p');
  disclosure.dataset.startDisclosure = '';
  disclosure.textContent = $('lifecycle-disclosure').textContent;
  parent.append(disclosure);
};
const mainHomes = new Map();
const restoreMainActions = (retained) => {
  for (const [button, {parent, next, form}] of mainHomes) {
    if (retained.has(button)) continue;
    if (parent.isConnected) parent.insertBefore(button, next?.parentNode === parent ? next : null);
    else button.remove();
    if (form === null) button.removeAttribute('form'); else button.setAttribute('form', form);
    for (const control of [button, ...button.querySelectorAll('.main-action')]) {
      control.classList.remove('main-action');
      if (!control.className) control.removeAttribute('class');
    }
    mainHomes.delete(button);
  }
};
// A purchase whose server was handed over is over.
const openPurchase = store => Boolean(store.procurement?.phase && store.procurement.phase !== 'handed_off');
const machineStepStatus = store => {
  const purchase = store.procurement ?? {};
  return store.readiness?.expired ? 'Published host-key wait expired after three hours. First contact is stopped.'
    : store.readiness?.inactive ? 'Machine checks are paused. Open the machine step for details.'
    : payReadiness(purchase) ? `${readinessWait(store)} ${store.readiness?.checked_at ? `Last check: ${localTime(store.readiness.checked_at)}.` : 'The machine has not been checked yet.'}`
    : purchase.phase ? purchaseStatus(purchase) : store.poc_targets?.length ? 'Machine saved. Review it before Start session.'
    : orderStepText[document.body.dataset.screen] ?? 'Choose a new or existing machine.';
};
const renderSteps = store => {
  const unlocked = store.state === 'unlocked';
  const active = unlocked && !ceremony;
  const sessions = (store.sessions ?? []).filter(session => session.session_state !== 'ended');
  const current = !active ? 'store' : sessions.length || store.tasks?.length ? 'task'
    : !store.credit?.can_start && !store.poc_configuration?.key_set ? 'credit'
    : store.poc_targets?.length ? 'task' : 'machine';
  if (current !== previousStep) {
    if (foldChoices.get(current) === false) foldChoices.delete(current);
    previousStep = current;
  }
  // One state per server: work whose session is over and was replaced is history, on the server's page.
  const shown = (store.tasks ?? []).filter(task => task.ai_key_renewal || !workspace.superseded(task));
  const messages = {
    store: texts[store.state] ?? store.state,
    credit: store.credit_error || creditBalanceText(store.credit) || (!store.credit?.account ? 'No inference credit yet.' : 'Inference credit balance not read yet.'),
    machine: machineStepStatus(store),
    task: shown.map(task => workspace.unfinished(task) && !fixedSteps(task) ? `${task.machine}: the setup is not finished` : `${task.machine}: ${taskState(task, sessions.find(s => s.identity === task.start_session), store)}${task.inference_retry ? ' — waiting to retry the AI connection' : ''}${task.pause_reason && !routineTask(task) ? ' — ' + plainPause(task.pause_reason) : ''}`).join(' ') || workspace.finishStep() || (store.lifecycle_state === 'reconciling' ? 'Waiting to revalidate the saved session.' : sessions.length ? 'Session open. Set or continue its goal.' : 'No session started.'),
  };
  if (!active) for (const name of ['credit', 'machine', 'task'].filter(name => name !== 'credit' || !unlocked)) messages[name] = unlocked ? 'Record the seed backup to continue.' : name === 'machine' && store.state === 'locked' ? 'Unlock to continue checking the machine.' : 'Open the local store to view this step.';
  for (const name of stepNames) {
    const step = document.querySelector(`[data-step="${name}"]`);
    step.dataset.current = String(current === name);
    const statusLine = $(name === 'credit' ? 'credit-status' : `step-${name}-status`);
    statusLine.textContent = messages[name];
    if (name === 'task' && active && shown.some(routineTask)) {
      statusLine.dataset.taskHeading = shown.map(task => `${task.machine}: ${routineTask(task) ? 'waiting for the machine' : taskStatus(task.status, task)}${task.inference_retry ? ' — waiting to retry the AI connection' : ''}${task.pause_reason && !routineTask(task) ? ' — ' + plainPause(task.pause_reason) : ''}`).join(' ');
      const text = document.createElement('span'); text.textContent = messages[name]; statusLine.replaceChildren(text);
    } else delete statusLine.dataset.taskHeading;
    const waitingInvoice = store.procurement?.payment && !store.procurement.payment.is_paid
      && !invoiceExpired(invoiceDeadline(store.procurement))
      && store.error === 'Waiting for external payment of the displayed initial invoice; Refresh later.';
    const reviewQuote = store.procurement?.phase === 'initial_invoice' && store.procurement?.billing && !store.procurement?.payment
      && store.error === 'Review the current initial Lightning quote and explicitly approve issuance for the first approved billing period.';
    // After paying, the machine step already says in plain words what the page waits for.
    const startWait = payReadiness(store.procurement ?? {}) && /^Waiting for /.test(store.error ?? '');
    // Offers that did not load have their own words and button. These texts speak of a purchase, and there is none.
    const offersOnly = !providerCatalogue && !openPurchase(store) && /^Provider (request incomplete|work paused|response refused)/.test(store.error ?? '');
    const actionError = name === 'machine' && (messages.machine === store.error || waitingInvoice || reviewQuote || startWait || offersOnly) ? '' : store.error;
    const errors = [name === (store.page_error_step ?? 'store') ? actionError : '', name === 'task' ? pocKeyRefusal : ''];
    $(`step-${name}-error`).textContent = [...new Set(errors.filter(Boolean))].join(' ');
    $(`step-${name}-fold`).open = foldChoices.get(name) ?? false;
    step.querySelectorAll('.main-action').forEach(button => { button.classList.remove('main-action'); if (!button.className) button.removeAttribute('class'); });
  }
  const retained = new Set();
  const emphasize = (name, controls) => {
    const offered = controls.filter(button => {
      if (!button || button.closest('[hidden]') || button.closest('[data-step]')?.dataset.step !== name) return false;
      const home = mainHomes.get(button.form ?? button)?.parent;
      return !home || (home.isConnected && !home.closest('[hidden]'));
    });
    const button = offered.find(button => !button.disabled) ?? offered[0];
    if (!button) return;
    button.classList.add('main-action');
    // Keep this decision beside the uncertainty the operator is accepting.
    if (button.hasAttribute('data-pending-retry')) return;
    // Move the existing form intact when its action is inside optional settings.
    // Controls already beside their required facts keep their original container.
    const node = button.form ?? button;
    if (mainHomes.has(node)) { retained.add(node); return; }
    if (button.closest('#tau-provider-existing') || !button.closest(`#tau-step-${name}-fold`)) return;
    mainHomes.set(node, {parent: node.parentNode, next: node.nextSibling, form: node.getAttribute('form')});
    retained.add(node);
    $(`step-${name}-action`).append(node);
  };
  emphasize('store', [$('create'), el('m10-restore-submit'), $('unlock'), $('seed-backup-answer'), $('seed-backup-check'), $('redisplay')]);
  emphasize('credit', [$('credit-invoice'), $('credit-check'), $('credit-configure'), $('poc-inference-form').querySelector('button')]);
  const purchase = store.procurement;
  const catalogue = $('provider-catalogue');
  const machineAction = purchase?.stop ? $('provider-stop')
    : !store.provider_configuration?.key_set ? catalogue
    : purchase?.phase === 'email_verification' ? (purchase.email_entered ? $('provider-email-check') : $('provider-email-form').querySelector('button'))
    : purchase?.phase === 'initial_invoice' ? $('provider-invoice')
    : purchase?.phase && !['terms_changed', 'handed_off'].includes(purchase.phase) ? $('provider-resume')
    : purchase?.selection ? $('provider-approval-form').querySelector('button')
    : providerCatalogue ? $('provider-selection-form').querySelector('button') : catalogue;
  emphasize('machine', [machineAction, $('setup-approve')]);
  const taskControls = selector => [...document.querySelector('[data-step="task"]').querySelectorAll(selector)];
  const needsDeclaration = (store.setup ?? []).some(machine => machine.summary ? !machine.declared : !machine.declaration);
  const workingTasks = new Set((store.tasks ?? []).filter(task => !task.summary &&
    !['complete', 'abandoned', 'paused'].includes(task.status) && !awaitingAiKey(task) && !awaitingOperator(task) &&
    sessions.some(session => session.identity === task.start_session && session.bound_set.length === 1 &&
      session.bound_set[0] === task.machine)).map(task => task.id));
  emphasize('task', [
    ...taskControls('[data-verify-clock]'),
    ...taskControls('[data-requirements-decision="approve"]'),
    ...(needsDeclaration ? taskControls('[data-poc-propose]') : []),
    ...taskControls('[data-pending-retry]'),
    ...taskControls('[data-main-task]'),
    ...taskControls('[data-task] button').filter(button => button.textContent === 'Resume' &&
      !workingTasks.has(button.closest('[data-task]').dataset.task)),
    ...taskControls('[data-start-accepted-goal], [data-goal-enter], [data-bind]'),
    ...taskControls('#tau-poc-targets button').filter(button => button.textContent.startsWith('Start session ') &&
      !sessions.some(session => session.bound_set.some(machine => button.textContent === `Start session ${machine}`))),
    ...(!workingTasks.size ? taskControls('[data-poc-propose], [data-end-session], [data-delivery-check], [data-task] button, #tau-poc-targets button') : []),
  ]);
  restoreMainActions(retained);

};
let renderedReport;
let renderedReportJson;
const reportJson = ({payment_timer, ...content}) => JSON.stringify(content);
const taskDetails = new Map();
const taskKeyDetails = new Map();
const taskHistoryPageSize = 20;
let taskHistory;
const taskHistoryCount = store => Number.isSafeInteger(store.earlier_task_count) && store.earlier_task_count > 0
  ? store.earlier_task_count : 0;
const newerTaskFirst = (a, b) => {
  const first = a.creation_rank ?? '', second = b.creation_rank ?? '';
  return first === second ? 0 : first > second ? -1 : 1;
};
const taskDetailsAvailable = store => store?.state === 'unlocked' &&
  store.seed_backup_stage === 'inactive' && !['suspended', 'reconciling'].includes(store.lifecycle_state);
const readTaskHistory = page => {
  const request = crypto.randomUUID();
  taskHistory = {page, request};
  snapshotWorker().postMessage({task_details: {page, request}});
};
const readTaskDetails = (id, revision, rank) => {
  const request = crypto.randomUUID();
  taskDetails.set(id, {request, pending: true, revision, rank});
  snapshotWorker().postMessage({task_details: {id, request}});
};
const refreshTaskHistory = (store, newReport) => {
  if (store.lifecycle_state === 'ended') taskDetails.clear();
  const supplied = new Map((store.tasks ?? []).map(task => [task.id, task]));
  for (const [id, opened] of taskDetails) {
    const task = supplied.get(id);
    if (task && !task.summary) taskDetails.delete(id);
    // Outside the report there is no current revision to compare. Re-read any open card, and any
    // card kept from older holdings (twr-uyd).
    else if (newReport && (!task || (opened.task?.revision ?? opened.revision) !== task.revision &&
                           opened.revision !== task.revision) ||
             opened.task && !opened.pending && !heldCurrent(opened)) {
      readTaskDetails(id, task?.revision, task?.creation_rank ?? opened.rank);
    }
  }
  if (newReport && taskHistory) {
    const pages = Math.ceil(taskHistoryCount(store) / taskHistoryPageSize);
    if (pages) readTaskHistory(Math.min(taskHistory.page, pages - 1));
    else taskHistory = undefined;
  }
};
const deliveryDetails = {entry: new Map(), commands: new Map()};
let commandHistoryCustody;
const advanceCommandHistoryCustody = (revision, keep) => {
  if (!Number.isSafeInteger(revision) || revision <= 0 || revision < (commandHistoryCustody ?? 0)) return false;
  if (commandHistoryCustody !== undefined && revision > commandHistoryCustody) {
    taskKeyDetails.clear();
    for (const machine of deliveryDetails.commands.keys()) {
      if (machine !== keep) deliveryDetails.commands.delete(machine);
    }
  }
  commandHistoryCustody = revision;
  return true;
};
const endedSessions = new Map();
const endedSessionFolds = new Map();
const sessionHistoryPageSize = 20;
const earlierSessionCount = machine => Number.isSafeInteger(machine?.earlier_session_count)
  ? Math.max(machine.earlier_session_count, 0) : 0;
const sessionHistoryAvailable = store => taskDetailsAvailable(store) &&
  store.lifecycle_state !== 'ended' && !suspended && document.visibilityState === 'visible';
const purchaseHistoryPageSize = 20;
let purchaseHistory;
const earlierPurchaseCount = purchase => Number.isSafeInteger(purchase?.completed_count)
  ? Math.max(purchase.completed_count, 0) : 0;
const readPurchaseHistory = page => {
  const request = crypto.randomUUID();
  purchaseHistory = {page, request};
  snapshotWorker().postMessage({task_details: {history: 'purchases', page, request}});
};
const refreshPurchaseHistory = store => {
  if (!purchaseHistory) return;
  const pages = Math.ceil(earlierPurchaseCount(store.procurement) / purchaseHistoryPageSize);
  if (pages && sessionHistoryAvailable(store)) readPurchaseHistory(Math.min(purchaseHistory.page, pages - 1));
  else purchaseHistory = undefined;
};
const readEndedSessions = (machine, page) => {
  const request = crypto.randomUUID();
  endedSessions.set(machine, {page, request});
  snapshotWorker().postMessage({task_details: {machine, page, request}});
};
const refreshEndedSessions = store => {
  if (!endedSessions.size) return;
  const counts = new Map((store.setup ?? []).map(machine => [machine.entry?.machine, earlierSessionCount(machine)]));
  for (const [machine, {page}] of endedSessions) {
    const pages = Math.ceil((counts.get(machine) ?? 0) / sessionHistoryPageSize);
    if (pages && sessionHistoryAvailable(store)) readEndedSessions(machine, Math.min(page, pages - 1));
    else endedSessions.delete(machine);
  }
};
const clearDetails = () => {
  taskDetails.clear();
  taskKeyDetails.clear();
  taskHistory = undefined;
  purchaseHistory = undefined;
  deliveryDetails.entry.clear();
  deliveryDetails.commands.clear();
  commandHistoryCustody = undefined;
  endedSessions.clear();
};
let taskDetailsStore, latestHoldings, reportHasHoldings, aggregateFocus;
const protectedContent = '#tau-poc, #m12-held';
const reportFocus = () => {
  const active = document.activeElement;
  return active === document.body && aggregateFocus?.node.isConnected ? aggregateFocus.node : active;
};
const reportSelection = node => [node?.selectionStart, node?.selectionEnd, node?.selectionDirection];
const focusReport = (node, selection) => {
  if (!node) return;
  if (document.body.dataset.withheld === 'pending' && node.closest(protectedContent)) {
    aggregateFocus = {node, selection};
    return;
  }
  node.focus({preventScroll: true});
  if (Number.isInteger(selection?.[0])) node.setSelectionRange(...selection);
};
const observeHoldings = stamp => {
  if (Number.isSafeInteger(stamp) && stamp > (latestHoldings ?? 0)) latestHoldings = stamp;
};
// twr-uyd: a kept details body is drawn only while no newer holdings were reported than the ones it
// was protected under; an older one is read again under the current holdings before it shows.
const heldCurrent = state => reportHasHoldings && state?.holdings === latestHoldings;
const keptTask = opened => opened?.task && heldCurrent(opened) ? opened.task : undefined;
const keptDelivery = machine => {
  const state = deliveryDetails.entry.get(machine);
  return state?.value && heldCurrent(state) ? state.value : undefined;
};
const updateCreatePassphrase = (state, error) => {
  const value = $('passphrase').value;
  $('confirm-field').hidden = state !== 'none' || value === '';
  if (value === '') $('confirm').value = '';
  const warning = $('passphrase-warning');
  warning.hidden = state !== 'none' || [...value].length >= 16 ||
    (value === '' && error === 'The two passphrases differ.');
  warning.textContent = value === ''
    ? "With no passphrase, anyone who can open this browser, or copy its data, can open the vault. They then hold its recovery phrase, which reaches every server and relay pass, and can spend its AI credit."
    : "A passphrase shorter than 16 characters can be guessed by anyone who copies this browser’s data, with no limit on tries. They then hold the vault’s recovery phrase, which reaches every server and relay pass, and can spend its AI credit. Nobody can recover a passphrase for you.";
};
// Offline, a tap that would send something is held in the vault with Cancel, and released once
// when the network returns. The vault records each release before it is sent.
let heldItems = [];
const heldReleasing = new Set();
const renderOffline = () => { document.getElementById('m12-offline').hidden = navigator.onLine; };
const releaseHeld = () => {
  if (!navigator.onLine || !worker) return;
  for (const item of heldItems) {
    if (heldReleasing.has(item.id)) continue;
    heldReleasing.add(item.id);
    worker.postMessage({held: {ask: {kind: 'release', id: item.id}}});
  }
};
const holdTap = (sender, tap) => sender?.postMessage({held: {ask: {kind: 'hold', tap}}});
const renderHeld = items => {
  const before = heldItems;
  heldItems = Array.isArray(items) ? items.filter(item => typeof item?.id === 'string') : [];
  for (const item of before) {
    if (heldItems.some(held => held.id === item.id)) continue;
    heldReleasing.delete(item.id);
    if (item.kind === 'step') workspace.heldSettled(item.machine);
  }
  const list = document.getElementById('m12-held');
  list.hidden = !heldItems.length;
  list.replaceChildren(...heldItems.map(item => {
    const row = document.createElement('div');
    row.className = 'held-item';
    row.dataset.held = item.id;
    const text = document.createElement('p');
    const what = (Array.isArray(item.lines) ? item.lines : []).filter(line => typeof line === 'string').join(' ');
    text.textContent = `Held — sends when you are back online. ${item.machine ?? ''}: ${what}`;
    const cancel = document.createElement('button');
    cancel.type = 'button';
    cancel.className = 'secondary';
    cancel.textContent = 'Cancel';
    cancel.addEventListener('click', () => { cancel.disabled = true; worker?.postMessage({held: {ask: {kind: 'cancel', id: item.id}}}); });
    row.append(text, cancel);
    return row;
  }));
  releaseHeld();
};
const render = (store, forceRender = false) => {
  let report;
  if (store.payment_timer === true) {
    report = reportJson(store);
    if (renderedReport !== undefined) renderedReportJson ??= reportJson(renderedReport);
    if (report === renderedReportJson && !store.error && !store.credit_error && !forceRender &&
        !(taskKeyDetails.size && store.command_history_custody === undefined)) return;
  }
  if (typeof store.provider_selection_reviewed === 'number' && store.provider_selection_reviewed !== quoteRequest) {
    delete store.provider_selection_reviewed;
    if (!quoteRequest) $('provider-size-missing').textContent = 'You changed your choice. Press Continue for its price.';
  }
  renderedReport = store;
  renderedReportJson = report;
  reportHasHoldings = Number.isSafeInteger(store.holdings_stamp) && store.holdings_stamp > 0;
  observeHoldings(store.holdings_stamp);
  if (store.state !== 'unlocked' || ['suspended', 'reconciling', 'ended'].includes(store.lifecycle_state) ||
      store.lifecycle_generation !== taskDetailsStore?.lifecycle_generation) {
    machineFileLists.clear();
    for (const key of fileDownloads.keys()) if (JSON.parse(key)[0].startsWith('machine:')) fileDownloads.delete(key);
  }
  if (!taskDetailsAvailable(store) ||
      store.lifecycle_generation !== taskDetailsStore?.lifecycle_generation) clearDetails();
  else {
    const newReport = store !== taskDetailsStore;
    refreshTaskHistory(store, newReport);
    const custodyUnconfirmed = newReport && commandHistoryCustody !== undefined &&
      store.command_history_custody === undefined;
    if (newReport) {
      taskKeyDetails.clear();
      refreshEndedSessions(store);
      refreshPurchaseHistory(store);
      advanceCommandHistoryCustody(store.command_history_custody);
    }
    const machines = new Set((store.delivery ?? []).map(entry => entry.machine));
    const deliverySummaries = new Set((store.delivery ?? []).filter(entry => entry.summary).map(entry => entry.machine));
    for (const machine of deliveryDetails.entry.keys()) if (!deliverySummaries.has(machine)) deliveryDetails.entry.delete(machine);
    for (const [machine, state] of deliveryDetails.entry) {
      if (state.pending || !state.value || heldCurrent(state)) continue;
      state.request = crypto.randomUUID();
      state.pending = true;
      state.value = undefined;
      state.error = false;
      snapshotWorker().postMessage({delivery_details: {machine, request: state.request, kind: 'entry'}});
    }
    for (const machine of deliveryDetails.commands.keys()) if (!machines.has(machine)) deliveryDetails.commands.delete(machine);
    for (const entry of store.delivery ?? []) {
      const opened = deliveryDetails.commands.get(entry.machine);
      if (!opened) continue;
      const knownRevision = opened.page?.reports_revision ?? opened.reportRevision;
      if (entry.reports_revision > knownRevision) {
        readCommandHistory(entry.machine, entry.reports_revision);
      } else if (custodyUnconfirmed) {
        readCommandHistory(entry.machine, knownRevision, opened.page?.offset ?? opened.offset,
          opened.page?.reports_revision ?? opened.revision, opened.previous);
      }
    }
  }
  taskDetailsStore = store;
  const focused = reportFocus();
  const focusedHistory = focused?.closest('details[data-ended-sessions]');
  const focusedCommands = focused?.closest('[data-command-history]');
  const selection = reportSelection(focused);
  for (const details of document.querySelectorAll('details[data-fold-key]')) {
    rawFoldChoices.set(details.dataset.foldKey, details.open);
  }
  const { state } = store;
  if (state !== 'unlocked') $('task-results')?.replaceChildren();
  $('store-state').dataset.lifecycle = store.lifecycle_state ?? '';
  if (store.seed_backup_stage !== undefined) ceremony = state === 'unlocked' && store.seed_backup_stage !== 'inactive';
  if (['locked', 'none', 'refused'].includes(state)) ceremony = false;
  // The storage note belongs to an open store, after the seed words: nothing on the create or locked screens.
  $('persist').hidden = state !== 'unlocked' || ceremony;
  if (state !== 'none' && state !== 'working') vaultMode = 'create';
  if (['none', 'locked', 'unlocked', 'refused'].includes(state)) {
    if (restoreWanted && state === 'none') vaultMode = 'restore';
    restoreWanted = false;
  }
  workspace.sync(store, ceremony, state === 'none' && vaultMode === 'restore');
  conversation.sync(ceremony ? {state: 'ceremony'} : store);
  renderHeld(state === 'unlocked' && !ceremony ? store.held ?? [] : []);
  $('session-controls').replaceChildren();
  renderSetup(store);
  renderPoc(store);
  if (unlockPageMarks?.rendering) {
    const started = unlockNow();
    renderTasks(store);
    unlockPageMarks.cards_ms += unlockNow() - started;
    const slot = $('tasks');
    unlockPageMarks.cards = slot?.querySelectorAll(':scope > [data-task]').length ?? 0;
    unlockPageMarks.card_nodes = slot?.querySelectorAll('*').length ?? 0;
  } else renderTasks(store);
  $('store').dataset.state = state;
  const missingEnvelope = state === 'refused' && store.reason === 'records without an envelope';
  $('store-explanation').textContent = missingEnvelope
    ? 'This vault is missing its unlock file. If a restore was interrupted, choose “Start over without this vault” below, then restore again with your 12 recovery words and server list.'
    : state === 'refused' ? `The local store is refused: ${store.reason}. Reload the page to try again.` : '';
  el('m10-reload').hidden = state !== 'refused';
  const restoring = state === 'none' && vaultMode === 'restore';
  el('m10-vault-mode').hidden = state !== 'none';
  el('m10-mode-create').setAttribute('aria-pressed', String(!restoring));
  el('m10-mode-restore').setAttribute('aria-pressed', String(restoring));
  el('m10-restore').hidden = !restoring;
  el('m10-restore-submit').hidden = !restoring;
  if (state === 'unlocked' || state === 'refused') {
    el('m10-restore-words').value = el('m10-restore-list').value = $('passphrase').value = $('confirm').value = '';
  }
  el('m10-words-warning').hidden = !(state === 'none' && !restoring) && !(state === 'locked' && redisplay);
  const forgot = el('m10-forgot');
  if (forgot.hidden !== !['locked', 'refused'].includes(state)) {
    forgot.hidden = !forgot.hidden;
    resetForgot();
  }
  forgot.querySelector('summary').textContent = state === 'refused' ? 'Start over without this vault' : 'Forgot passphrase?';
  if (!['none', 'locked'].includes(state)) hidePassphrases();
  $('create-help').hidden = state !== 'none';
  el('vault-about').hidden = state !== 'none' || restoring;
  $('create').hidden = state !== 'none' || restoring;
  updateCreatePassphrase(state, store.error);
  $('passphrase-field').hidden = state !== 'none' && state !== 'locked';
  $('passphrase').autocomplete = state === 'none' ? 'new-password' : 'current-password';
  $('passphrase').enterKeyHint = state === 'none' ? 'next' : 'go';
  $('unlock').hidden = state !== 'locked';
  $('lock').hidden = state !== 'unlocked';
  const stage = store.seed_backup_stage;
  const active = state === 'unlocked' && typeof stage === 'string' && stage !== 'inactive';
  clearWords();
  $('seed-backup').hidden = !active;
  $('seed-backup-answer').hidden = stage !== 'showing_words';
  $('seed-backup-entry').hidden = stage !== 'answering';
  // A failed check shows the words again. What was typed waits here, and goes back into the field
  // with the word the list does not hold selected once the re-entry opens again.
  if (!active || (stage !== 'showing_words' && stage !== 'answering')) $('seed-backup-input').value = reentryDraft = reentryMiss = '';
  else if (reentryDraft && store.error) reentryMiss = store.error;
  if (stage === 'showing_words') $('seed-backup-input').value = '';
  else if (stage === 'answering' && reentryMiss && reentryDraft) {
    $('seed-backup-input').value = reentryDraft;
    reentryDraft = '';
    const position = Number(/position (\d+)/.exec(reentryMiss)?.[1]);
    if (position) selectWord($('seed-backup-input'), position);
  }
  $('redisplay').hidden = state !== 'unlocked' || active;
  const completion = store.seed_backup_completion;
  $('seed-completion').textContent = '';
  if (state === 'unlocked' && completion) {
    $('seed-completion').textContent = completion === 'full_reentry'
      ? ' Seed-backup record: all twelve words re-entered.'
      : ' Seed-backup record: re-entry check skipped.';
  }
  $('seed-backup-state').textContent = active
    ? [stage === 'showing_words'
      ? 'Write these 12 words on paper in order and keep them private. Stay on this screen until you have copied them. Leaving it hides them.'
      : stage === 'answering' ? 'Type all 12 words to confirm your copy, or skip.'
      : stage === 'append_failed' ? 'Your seed backup could not be saved. Reload this page to try again.' : 'Seed backup.',
    store.seed_backup_owed
      ? 'Until this is recorded, no new machine, relay pass or handover is allowed.'
      : stage !== 'append_failed' && 'You asked to see the words again: confirm all 12 words or skip.',
    store.error || (stage === 'answering' && reentryMiss)].filter(Boolean).join(' ')
    : '';
  if (state === 'locked' && redisplay) $('store-explanation').textContent += ' Enter the local passphrase again to show the seed backup.';
  renderSteps(store);
  for (const details of document.querySelectorAll('details[data-fold-key]')) {
    if ((details.dataset.endedSessions || details.dataset.purchaseHistory !== undefined) &&
        !sessionHistoryAvailable(store)) continue;
    details.open = rawFoldChoices.get(details.dataset.foldKey) ?? false;
  }
  // Revalidation temporarily withholds cards without retiring their records.
  if (state === 'unlocked' && store.lifecycle_state !== 'reconciling' && Array.isArray(store.tasks)) {
    const offered = new Set([...document.querySelectorAll('details[data-fold-key]')].map(details => details.dataset.foldKey));
    for (const key of rawFoldChoices.keys()) if (!offered.has(key)) rawFoldChoices.delete(key);
  }
  if (focused?.isConnected && document.activeElement !== focused && focused.getClientRects().length) {
    focusReport(focused, selection);
  } else if (focusedHistory && !focused.isConnected) {
    const fold = document.querySelector(`[data-ended-sessions="${CSS.escape(focusedHistory.dataset.endedSessions)}"]`);
    const direction = focused.dataset.sessionHistoryPage;
    const button = direction && fold?.querySelector(`[data-session-history-page="${direction}"]`);
    focusReport(button && !button.disabled ? button : fold?.querySelector('summary'));
  }
  if (focusedCommands && !focused.isConnected) {
    const history = document.querySelector(`[data-command-history="${CSS.escape(focusedCommands.dataset.commandHistory)}"]`);
    const action = focused.dataset.commandHistoryAction;
    const button = action && history?.querySelector(`[data-command-history-action="${action}"]`);
    focusReport(button && !button.disabled ? button : history?.querySelector('[data-delivery-details="commands"]'));
  }
  renderProgress(store);
  rental.sync(store, ceremony);
  rental.draw();
  workspace.render();
  conversation.render();
  checkPageAggregate(store);
};
// The worker checks each publication before release. Check the assembled page as well,
// since a held value can span adjacent text or attributes.
let aggregateChecked, aggregateRequest;
// A press that ends while the check hides the page reaches no control. The control under the finger
// gets it when the page shows again: within a second, if nothing on the page has changed since the finger
// went up and nothing lies over the control. A press that begins on the hidden page is not kept: the
// person does not see what is under the finger.
let pressed, missed;
const controlAt = (x, y) => document.elementFromPoint(x, y)?.closest('button, a, summary, label, input[type="checkbox"], input[type="radio"]');
addEventListener('pointerdown', ({clientX, clientY}) => {
  // On the hidden page this finds nothing.
  const node = controlAt(clientX, clientY);
  pressed = node?.closest(protectedContent) && {node, words: node.textContent};
  missed = undefined;
}, true);
addEventListener('click', ({isTrusted, target, clientX, clientY}) => {
  if (!isTrusted) return;
  const press = pressed;
  pressed = undefined;
  if (!press || document.body.dataset.withheld !== 'pending' || press.node.contains(target)) return;
  if (press.node.textContent === press.words && !press.node.disabled) {
    missed = {node: press.node, x: clientX, y: clientY, page: pageAggregate(), until: Date.now() + 1000};
  }
}, true);
const giveMissedPress = () => {
  const press = missed;
  missed = undefined;
  if (press && Date.now() <= press.until && pageAggregate() === press.page && controlAt(press.x, press.y) === press.node) queueMicrotask(() => press.node.click());
};
const showAggregateState = state => {
  const {activeElement, body} = document;
  // Visibility changes can blur the active control before the worker answers.
  if (state === 'pending' && body.dataset.withheld !== 'pending' && activeElement?.closest(protectedContent)) {
    aggregateFocus = {node: activeElement, selection: reportSelection(activeElement)};
  }
  if (state) body.dataset.withheld = state;
  else delete body.dataset.withheld;
  if (state !== 'pending') {
    const saved = aggregateFocus;
    aggregateFocus = undefined;
    if (!state && saved?.node.isConnected && document.activeElement === body) {
      focusReport(saved.node, saved.selection);
    }
    if (state) missed = undefined;
    else giveMissedPress();
  }
  const notice = document.getElementById('m14-withheld');
  if (notice) notice.hidden = state !== 'aggregate';
};
const resetPageAggregate = () => {
  aggregateChecked = aggregateRequest = aggregateFocus = missed = undefined;
  showAggregateState(undefined);
};
const pageAggregate = () => {
  const parts = [];
  const walk = node => {
    if (node.nodeType === Node.TEXT_NODE) parts.push(node.data);
    if (node.nodeType !== Node.ELEMENT_NODE ||
        node.matches('input, textarea, select, script, style, template, #tau-store, #tau-seed-backup')) return;
    for (const attribute of node.attributes) parts.push(attribute.value);
    for (const child of node.childNodes) walk(child);
  };
  walk(document.getElementById('m12-held'));
  walk($('poc'));
  return parts.join('');
};
const checkPageAggregate = store => {
  if (!taskDetailsAvailable(store) || !worker) {
    resetPageAggregate();
    return;
  }
  const holdings = reportHasHoldings ? latestHoldings : undefined;
  const text = pageAggregate();
  const snapshot = JSON.stringify([holdings, text]);
  if (snapshot === aggregateChecked?.snapshot) {
    const {clean} = aggregateChecked;
    showAggregateState(clean === true ? undefined : clean === false ? 'aggregate' : 'pending');
    return;
  }
  // A mutation observer also covers smaller updates outside render(). Both paths run
  // before painting, and a reply for an earlier snapshot cannot reveal this one.
  showAggregateState('pending');
  if (!holdings || aggregateRequest) return;
  const request = crypto.randomUUID();
  aggregateRequest = {request, snapshot};
  worker.postMessage({page_aggregate: {request, text, holdings}});
};
const receivePageAggregate = data => {
  if (!aggregateRequest || data.request !== aggregateRequest.request) return;
  aggregateChecked = {...aggregateRequest, clean: data.clean};
  aggregateRequest = undefined;
  observeHoldings(data.holdings);
  checkPageAggregate(taskDetailsStore);
  if (document.body.dataset.withheld === 'aggregate') clearDetails();
};

const aggregateObserver = new MutationObserver(() => checkPageAggregate(taskDetailsStore));
for (const root of [document.getElementById('m12-held'), $('poc')]) {
  aggregateObserver.observe(root, {subtree: true, attributes: true, childList: true, characterData: true});
}

const progressView = {result: null, rows: new Map(), more: null};
const renderProgress = (store) => {
  const hidden = store.state === undefined || ['starting', 'working', 'locking'].includes(store.state);
  const rows = [
    ['store', 'Make your store'],
    ['credit', 'Buy AI credit'],
    ['approve', 'Choose and approve the machine'],
    ['pay', 'Pay for the machine'],
    ['start', 'Machine starting'],
    ['setup', 'Setting up'],
    ['checks', 'Final checks'],
  ];
  let done = rows.map(() => false);
  let skipped = rows.map(() => false);
  let current = 0;
  let line = '';
  let sizingLine;
  let step;
  if (store.state !== 'unlocked') {
    line = ({
      locked: 'Unlock to see where you are.',
      none: 'Waiting for you: make your store below.',
      'in-use': 'Waiting for the store to be free. See below.',
      refused: 'Your store could not be opened. See below.',
    })[store.state] ?? '';
  } else {
    const purchase = store.procurement ?? {};
    const targets = store.poc_targets ?? [];
    const target = machine => targets.find(t => t.machine === machine);
    const liveSessions = (store.sessions ?? []).filter(session => session.session_state !== 'ended');
    const inLiveSession = task => liveSessions.some(session => session.identity === task.start_session);
    const setupFor = workspace.workOutcome;
    const selected = workspace.selectedMachine();
    const draft = !selected && Boolean(purchase.selection) && (!purchase.phase || purchase.phase === 'handed_off');
    const setupSession = draft ? liveSessions.find(session => {
      if (session.bound_set?.length !== 1) return false;
      const {task} = setupFor(session.bound_set[0]);
      return task && !task.verdict && task.status !== 'abandoned';
    }) : undefined;
    const followDraft = draft && !setupSession;
    // A new draft takes over unless a live session still has a setup in progress.
    const machine = followDraft ? undefined : selected ?? setupSession?.bound_set[0] ?? purchase.machine
      ?? liveSessions.find(session => session.bound_set?.length === 1)?.bound_set[0]
      ?? (targets.length === 1 ? targets[0].machine : undefined);
    const {session, task} = followDraft ? {} : setupFor(machine);
    const live = Boolean(task) && inLiveSession(task);
    const completed = new Set((store.setup ?? []).filter(row => row.completed_purchase === true).map(row => row.entry?.machine));
    const currentPurchase = machine !== undefined && machine === purchase.machine;
    const bought = !followDraft && (machine !== undefined ? currentPurchase || completed.has(machine)
      : targets.some(t => t.machine === purchase.machine || completed.has(t.machine)));
    const saved = !followDraft && (machine !== undefined ? Boolean(target(machine)) : targets.length > 0);
    skipped = [false, false, !bought && saved, !bought && saved, false, false, false];
    const checksPassed = [
      'Delivered (service and TCP checks only)',
      'Delivered (service, TCP and sign-in checks only)',
      'Delivered (service, TCP, sign-in and control-center checks only)',
    ].includes(task?.verdict);
    done = [
      !ceremony && store.seed_backup_stage === 'inactive',
      store.credit?.can_start === true || store.poc_configuration?.key_set === true,
      bought && (!currentPurchase || ['approved', 'registration_uncertain', 'registered', 'create_uncertain', 'email_verification',
        'initial_invoice', 'invoice_uncertain', 'payment_readiness', 'handed_off'].includes(purchase.phase) || saved),
      bought && (currentPurchase ? purchase.payment?.is_paid === true || purchase.phase === 'handed_off' || saved
        : completed.has(machine) || saved),
      currentPurchase ? purchase.phase === 'handed_off' || saved : saved,
      task?.status === 'verifying' || Boolean(task?.verdict),
      checksPassed,
    ];
    // Once a session or task exists, setup is where the user is: credit doesn't take over as the current step.
    const settingUp = Boolean(session || task);
    current = done.findIndex((value, index) => !value && !skipped[index] && !(index === 1 && settingUp));
    if (!done[0]) {
      const stage = store.seed_backup_stage;
      line = stage === 'showing_words' ? 'Waiting for you: write down your 12 words below.'
        : stage === 'answering' ? 'Waiting for you: type your 12 words below, or skip the check.'
        : stage === 'append_failed' ? 'Your words could not be saved. See below.'
        : ceremony ? 'Waiting for you: finish the 12 words below.' : '';
    } else if (['suspended', 'reconciling'].includes(store.lifecycle_state)) {
      line = 'Checking the saved session after the interruption; nothing to press yet.';
    } else if (current === 1) {
      line = 'Waiting for you: get AI credit below.';
    } else if (current === 2) {
      line = purchase.selection ? 'Waiting for you: review the machine and approve it below.'
        : 'Waiting for you: choose a machine below.';
    } else if (current === 3) {
      line = purchase.stop ? 'Waiting for you: decide below whether to stop this purchase.'
        : purchase.candidates?.length ? 'Waiting for you: choose below which machine this purchase uses.'
        : purchase.payment?.is_paid === false && invoiceExpired(invoiceDeadline(purchase))
          ? "The machine's invoice has expired. See the machine step below."
        : ({
          approved: 'Waiting for you: order the machine below.',
          registered: 'Waiting for you: order the machine below.',
          registration_uncertain: 'Waiting for you: check the order again below.',
          create_uncertain: 'Waiting for you: check the order again below.',
          invoice_uncertain: 'Waiting for you: check the order again below.',
          email_verification: 'Waiting for you: confirm your email with the provider.',
          initial_invoice: "Waiting for you: get the machine's invoice below, then pay it in your wallet.",
          payment_readiness: "Waiting for you: pay the machine's invoice in your wallet.",
        })[purchase.phase] ?? 'See the machine step below.';
    } else if (current === 4) {
      line = store.readiness?.expired || store.readiness?.inactive || store.readiness?.kind === 'refused'
        ? 'The machine check stopped. See the machine step below.'
        : 'Your machine is starting and being checked; nothing to press.';
    } else if (current === 5) {
      // The session card then offers only Verify issuer clock (see the goal card), whether or not a task started.
      line = session?.inference_limits?.state === 'clock-withheld' && !session.credit_backed
        ? 'Waiting for you: verify the issuer clock below.'
        : !task ? (!session ? 'Waiting for you: start the session below.'
          : session.goal ? 'Waiting for you: start the setup with its saved goal below.'
          : 'Waiting for you: give the session its goal below.')
        : task.status === 'abandoned' ? 'The setup was stopped. See its task card below.'
        : !live ? "The setup's session ended before it finished. See its task card below."
        : awaitingAiKey(task) ? 'Waiting for you: create the AI key below.'
        : awaitingOperator(task) ? 'Waiting for you: the setup has a question for you below.'
        : awaitingInferenceKey(task, session, store) ? 'Waiting for you: enter the AI key again below.'
        : awaitsDecision(task, session) ? 'Waiting for you: approve what the setup needs below.'
        : task.status === 'paused' ? 'Waiting for you: the setup is paused. The reason, and how to continue, are below.'
        : task.inference_retry ? 'Waiting to try the AI connection again; nothing to press.'
        : fixedSteps(task) ? 'The setup is working; nothing to press.'
        : task.status === 'waiting' ? 'Waiting for the machine to answer; nothing to press.'
        : 'The AI is working; nothing to press.';
      if (task && routineTask(task)) sizingLine = 'Waiting for the machine to answer; nothing to press.';
    } else if (current === 6) {
      // End session keeps a verifying task's status, but its checks stop: the ended guard comes first.
      line = task?.verdict ? (!checksPassed ? 'The setup was handed over with findings. Its task card says what.' : '')
        : task && !live ? "The setup's session ended before it finished. See its task card below."
        : session?.inference_limits?.state === 'clock-withheld' && !session.credit_backed ? 'Waiting for you: verify the issuer clock below.'
        : task?.status === 'verifying' ? 'Farseed is running its own final checks; nothing to press.' : '';
    }
    if (current === 5 && task && live && !task.summary && task.status !== 'abandoned') {
      const progress = taskProgress(task);
      const origin = taskProgressOrigin(task, progress);
      if (Number.isInteger(origin?.step) && origin.step >= 1 && origin.step <= 12 && controlCenterLabels.steps[origin.step]) {
        step = origin.step;
        rows[5][1] = `Setting up — step ${step} of 12`;
        line = `Step ${step}: ${controlCenterLabels.steps[step]}. ${line}`;
        if (sizingLine) sizingLine = `Step ${step}: ${controlCenterLabels.steps[step]}. ${sizingLine}`;
      } else if (origin?.step === 0 && origin.block === 'R2') {
        line = `Fixing a problem. ${line}`;
        if (sizingLine) sizingLine = `Fixing a problem. ${sizingLine}`;
      }
    }
  }
  // While the store step itself needs the user (create, unlock, the seed words), show only that step, so its controls
  // stay on a phone's first screen.
  const compact = current === 0;
  const result = {
    hidden,
    rows: hidden ? [] : rows.slice(0, compact ? 1 : rows.length).map(([key, text], index) => ({
      key,
      state: done[index] ? 'done' : skipped[index] ? 'skip' : current === index ? 'current' : 'todo',
      mark: done[index] ? '✓ ' : skipped[index] ? '– ' : current === index ? '▸ ' : '○ ',
      label: skipped[index] ? `${text} — not needed for a machine you added yourself` : text,
      current: current === index ? 'step' : null,
      line: current === index ? line : index === 6 && done.every((value, row) => value || skipped[row])
        ? 'Setup finished and its own checks passed. Its task card has the result.' : null,
      step: index === 5 && current === index && step !== undefined ? step : null,
      sizingLine: current === index ? sizingLine ?? null : null,
    })),
    more: !hidden && compact,
  };
  const signature = JSON.stringify(result);
  if (progressView.result === signature) return;

  const list = $('progress');
  if (list.hidden !== hidden) list.hidden = hidden;
  if (!hidden) {
    const shown = [];
    for (const data of result.rows) {
      let cached = progressView.rows.get(data.key);
      if (!cached) {
        const row = document.createElement('li');
        row.dataset.progressStep = data.key;
        const mark = document.createElement('span');
        mark.setAttribute('aria-hidden', 'true');
        const label = document.createElement('span');
        row.append(mark, label);
        cached = {row, mark, label, detail: null, strip: null, boxes: []};
        progressView.rows.set(data.key, cached);
      }
      const {row, mark, label} = cached;
      if (row.dataset.progressState !== data.state) row.dataset.progressState = data.state;
      if (mark.textContent !== data.mark) mark.textContent = data.mark;
      if (label.textContent !== data.label) label.textContent = data.label;
      if (row.getAttribute('aria-current') !== data.current) {
        if (data.current === null) row.removeAttribute('aria-current');
        else row.setAttribute('aria-current', data.current);
      }
      if (data.line !== null) {
        if (!cached.detail) {
          cached.detail = document.createElement('div');
          cached.detail.dataset.progressLine = '';
          cached.detail.append(document.createElement('span'));
        }
        if (cached.detail.textContent !== data.line) cached.detail.firstChild.textContent = data.line;
        if (data.sizingLine === null) delete cached.detail.dataset.progressSizing;
        else if (cached.detail.dataset.progressSizing !== data.sizingLine) cached.detail.dataset.progressSizing = data.sizingLine;
        if (![...row.children].includes(cached.detail)) {
          row.insertBefore(cached.detail, [...row.children].includes(cached.strip) ? cached.strip : null);
        }
      } else if ([...row.children].includes(cached.detail)) cached.detail.remove();
      if (data.step !== null) {
        if (!cached.strip) {
          cached.strip = document.createElement('div');
          cached.strip.dataset.progressStrip = '';
          cached.strip.setAttribute('role', 'img');
          for (let segment = 0; segment < 12; segment++) {
            const box = document.createElement('span');
            cached.boxes.push(box);
            cached.strip.append(box);
          }
        }
        const label = `Step ${data.step} of 12`;
        if (cached.strip.getAttribute('aria-label') !== label) cached.strip.setAttribute('aria-label', label);
        for (const [index, box] of cached.boxes.entries()) {
          if (index < data.step) {
            if (box.dataset.filled !== '') box.dataset.filled = '';
          } else if (box.dataset.filled !== undefined) delete box.dataset.filled;
        }
        if (![...row.children].includes(cached.strip)) row.append(cached.strip);
      } else if ([...row.children].includes(cached.strip)) cached.strip.remove();
      shown.push(row);
    }
    if (result.more) {
      if (!progressView.more) {
        progressView.more = document.createElement('li');
        progressView.more.dataset.progressMore = '';
        progressView.more.textContent = 'Six more steps after this.';
      }
      shown.push(progressView.more);
    }
    for (const child of [...list.children]) if (!shown.includes(child)) child.remove();
    for (const [index, row] of shown.entries()) {
      if (list.children[index] !== row) list.insertBefore(row, list.children[index] ?? null);
    }
  }
  progressView.result = signature;
};

// No message supplies question text.
// The signed bundle's machine-class question, word for word (spec/bundle/lockdown.toml, ARC-36a).
const classQuestion = "Will this server serve parties you have never met, including visitors to a public website?";
const classHelp = "If you answer Yes or Not sure, the server is treated as shared: no key that can spend money may be placed there, and it is set up apart from your other servers.";
const answers = [['no', 'No'], ['yes', 'Yes'], ['not_sure', 'Not sure']];
const askClass = (parent, machine, worker) => {
  paragraph(parent, classQuestion);
  paragraph(parent, classHelp);
  const controls = document.createElement('div');
  controls.dataset.classAnswers = '';
  for (const [answer, label] of answers) {
    const button = document.createElement('button');
    button.type = 'button';
    button.dataset.answer = answer;
    button.textContent = label;
    button.addEventListener('click', () => {
      for (const control of controls.children) control.disabled = true;
      worker.postMessage({ setup_answer: { machine, answer } });
    });
    controls.append(button);
  }
  parent.append(controls);
};
const paragraph = (parent, text) => {
  const p = document.createElement('p');
  p.textContent = text;
  parent.append(p);
  return p;
};
const rawDetails = (parent, value, identity) => {
  const details = document.createElement('details');
  details.hidden = true;
  const record = parent.closest('[data-machine], [data-task], [data-delivery-card], [id]');
  details.dataset.foldKey = JSON.stringify([identity ?? (record ? [...record.attributes]
    .filter(attribute => ['id', 'data-machine', 'data-task', 'data-delivery-card'].includes(attribute.name))
    .map(attribute => [attribute.name, attribute.value]) : []), value]);
  const summary = document.createElement('summary'); summary.textContent = 'Details';
  const text = document.createElement('pre'); text.dataset.rawJson = ''; text.textContent = JSON.stringify(value, null, 2);
  details.append(summary, text); parent.append(details);
  return details;
};
// One command's output as a person reads it: the exit status as a pill, each stream on its own,
// long output folded to twelve lines, a copy button, and a plain note when the page holds only
// the first part of a stream.
const OUTPUT_FOLD_LINES = 12;
const exitPill = (parent, content) => {
  const status = content?.exit_status;
  const word = commandResultWord(content);
  const pill = document.createElement('span');
  pill.className = 'pill'; pill.dataset.exitStatus = Number.isInteger(status) ? String(status) : '';
  pill.dataset.tone = status === 0 ? 'ok' : Number.isInteger(status) ? 'err' : 'warn';
  pill.textContent = Number.isInteger(status) ? `Exit ${status}` : word === 'result unknown' ? 'Result unknown' : 'Still running';
  parent.append(pill);
  return pill;
};
const outputStream = (parent, name, text, truncated) => {
  const block = document.createElement('div'); block.dataset.outputStream = name;
  paragraph(block, name === 'stdout' ? 'Output' : 'Error output');
  const output = document.createElement('pre'); output.dataset.commandOutput = ''; output.textContent = text; block.append(output);
  if (truncated) paragraph(block, 'Showing the first 1,024 characters of this output.').dataset.outputTruncated = '';
  const lines = text.replace(/\n$/, '').split('\n').length;
  const actions = document.createElement('div'); actions.className = 'output-actions';
  if (lines > OUTPUT_FOLD_LINES) {
    output.dataset.folded = '';
    const more = document.createElement('button'); more.type = 'button'; more.dataset.outputMore = '';
    const label = () => { more.textContent = 'folded' in output.dataset ? `Show all ${lines} lines` : `Show the first ${OUTPUT_FOLD_LINES} lines`; };
    more.addEventListener('click', () => {
      if ('folded' in output.dataset) delete output.dataset.folded; else output.dataset.folded = '';
      label();
    });
    label();
    actions.append(more);
  }
  if (text) {
    const copy = document.createElement('button'); copy.type = 'button'; copy.dataset.outputCopy = ''; copy.textContent = 'Copy';
    copy.setAttribute('aria-label', name === 'stdout' ? 'Copy output' : 'Copy error output');
    copy.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(text); copy.textContent = 'Copied'; }
      catch { copy.textContent = 'Copy unavailable'; }
    });
    actions.append(copy);
  }
  if (actions.childElementCount) block.append(actions);
  parent.append(block);
};
const detailFold = (parent, label, identity) => {
  const details = document.createElement('details');
  details.dataset.foldKey = JSON.stringify(identity);
  const summary = document.createElement('summary'); summary.textContent = label;
  details.append(summary); parent.append(details);
  return details;
};
// These summaries affect the page only; saved records retain their original text.
const shortLine = (value, limit = 80) => {
  const line = String(value ?? '').replace(/\s+/g, ' ').trim();
  if (line.length <= limit) return line;
  const cut = line.slice(0, limit - 1);
  const space = cut.lastIndexOf(' ');
  return `${space > 0 ? cut.slice(0, space) : cut}…`;
};
// One line that tells commands apart; the full text stays in Details. Only what is known to be harmless
// is shown and everything else is "…": the name of a listed program, its subcommand and the shipped
// tools, services and packages when they are listed, and for programs that work on folders a path made
// only of listed folder names. Options' values, addresses, quoted or written text and unknown words are
// never judged by their looks: they are not shown.
const listed = words => new Set(words.split(' '));
const shippedNames = recipes.flatMap(tool => [tool.checks[0].split(' ')[0], tool.service, tool.npmPackage, tool.npmPackage && `${tool.npmPackage}@latest`].filter(Boolean));
const wrapperPrograms = listed('sudo env timeout nohup');
const pathPrograms = listed('cd ls cat mkdir cp mv tail head grep');
const wordPrograms = new Set([...listed('apt apt-get dnf yum npm systemctl git docker podman ufw'), ...shippedNames]);
const namePrograms = listed('apt apt-get dnf yum dpkg pacman npm systemctl command which');
const knownPrograms = new Set([...wrapperPrograms, ...pathPrograms, ...wordPrograms, ...namePrograms,
  ...listed('awk bash chmod chown curl cut date df du echo export find free id install journalctl kill ln mktemp mysql node openssl pgrep printf ps python3 rm sed set sh sleep sort ss ssh stat tar tee test touch tr true umask uname unzip wc wget xargs')]);
const knownWords = listed('install update upgrade remove list show status enable disable start stop restart reload daemon-reload is-active is-enabled config check validate set get run build gateway doctor');
const knownNames = new Set([...shippedNames, ...listed('curl ca-certificates git nodejs npm archlinux-keyring')]);
const knownFolders = listed('etc systemd system usr local bin sbin lib share var log tmp opt srv root .local .config .hermes .openclaw .claude .codex .antigravity .t3');
// Options that take no value; the word after any other option is its value.
const plainOptions = listed('-- -a -E -f -g -H -i -l -la -n -p -q -r -R -s -S -Su -Sy -Syu -v -y --global --needed --no-pager --noconfirm --now --quiet --system --user --yes');
const knownPath = part => /^~?(?:\/|$)/.test(part)
  && part.split('/').slice(1).every((name, index, all) => knownFolders.has(name) || (!name && index === all.length - 1));
const commandSummary = command => {
  const parts = String(command ?? '').replace(/\\\n/g, ' ')
    .match(/#[^\n]*|\n|&&|\|\||[|;&()]|\d*[<>]+&?\d*|(?:"(?:[^"\\]|\\.)*"|'[^']*'|\\.|[^\s"'|;&<>()\\])+|\S/g) ?? [];
  const shown = [];
  let begin = 0, program = '', wrapper = '', words = true, value = false;
  const hide = () => { if (shown.at(-1) !== '…') shown.push('…'); };
  for (const part of parts) {
    if (part.startsWith('#')) continue;
    // What follows is written text, or more than a line of plain commands.
    if (/^(?:[()"'\\]|\d*<<.*)$/.test(part)) { hide(); break; }
    if (/^(?:\n|&&|\|\||[|;&])$/.test(part)) {
      // Leading preparation, such as a variable or a folder that is not shown, says nothing about the work.
      if (!begin && part !== '|' && (['', 'set', 'export', 'umask', 'true'].includes(program) || (program === 'cd' && shown.at(-1) === '…'))) shown.length = 0;
      else if (shown.length > begin) begin = shown.push(part === '\n' ? ';' : part);
      program = wrapper = ''; words = true; value = false;
    } else if (/^\d*[<>]/.test(part)) {
      hide();
      value = !/&\d+$/.test(part);
    } else if (value) {
      hide();
      value = false;
    } else if (part.startsWith('-')) {
      hide();
      value = !plainOptions.has(part) && !part.includes('=');
    } else if (!program) {
      const name = part.split('/').pop();
      if (/^\w+=/.test(part) || (wrapper === 'timeout' && /^\d+[smhd]?$/.test(part))) hide();
      else if (knownPrograms.has(name)) {
        shown.push(name);
        if (wrapperPrograms.has(name)) wrapper = name;
        else program = name;
      } else {
        hide();
        program = '…';
      }
    } else if (words && wordPrograms.has(program) && knownWords.has(part)) {
      shown.push(part);
      words = part !== 'set';
    } else {
      words = false;
      if ((namePrograms.has(program) && knownNames.has(part)) || (pathPrograms.has(program) && knownPath(part))) shown.push(part);
      else hide();
    }
  }
  const text = shown.join(' ').replace(/ ;/g, ';').replace(/(?: ?(?:&&|\|\||[|;&]))+$/, '').replace(/…(?:(?:;| (?:&&|\|\||[|&])) …)+(?=$|;| [|&])/g, '…');
  return shortLine(text === '…' ? 'command …' : text || 'command …', 90).replace('……', '…');
};
const awaitingAiKey = task => task?.proposal?.tool?.name === 'request_ai_key' && !task.ai_key_approved && !task.pending && !['complete', 'abandoned'].includes(task.status);
const awaitingOperator = task => task?.proposal?.tool?.name === 'ask_operator' && !task.pending && !['complete', 'abandoned'].includes(task.status);
const operatorLink = link => {
  if (typeof link !== 'string' || !link.length || new TextEncoder().encode(link).length > 2048 || /[\p{White_Space}\p{Cc}\\]/u.test(link) || !/^https:\/\//i.test(link)) return;
  const authority = link.slice(link.indexOf('://') + 3).split(/[/?#]/)[0];
  if (!authority || authority.includes('@')) return;
  try {
    const url = new URL(link);
    if (url.protocol === 'https:' && url.hostname && !url.username && !url.password) return url;
  } catch { /* Refuse malformed links without displaying their text. */ }
};
// A running task whose next step is an AI request, in a session the store reports as waiting for
// the key (after a reload or unlock). Available credit makes its own key, and a recorded command
// is collected without one.
const sessionKeyRequired = 'Inference key required for another request; existing job collection remains available.';
const aiSettingsChanged = 'Automatic inference waits for the admitted endpoint and model. Restore them, or explicitly Resume with the displayed configuration. Existing job collection remains available.';
// The standard setup's fixed steps need no AI until the person asks for its help.
const fixedSteps = task => Boolean(task?.standard_setup && task.standard_setup.help === null);
// Work of the fixed steps alone: no AI replied in it, so no text may speak of one.
const withoutAi = task => fixedSteps(task) && !task.requests;
// A fixed step whose result was lost, as when the server restarted under it. Each step does only what
// is not done yet, so it can simply run again; nothing else on the server waits for a result.
const cutStep = task => Boolean(fixedSteps(task) && task.status === 'paused' && task.pending && task.disposition_offer &&
  !task.disposition_offer.remaining.length && task.proposal?.call_id.startsWith('$fixed:'));
const nextAsksAi = task => !fixedSteps(task) && task.status === 'running' && !task.pending && !task.proposal && !task.verifying;
const awaitingInferenceKey = (task, session, store) => Boolean(session?.readiness_reason === sessionKeyRequired && nextAsksAi(task)
  && !(session.credit_backed && store.credit?.can_start));
const taskStatus = (status, task) => awaitingAiKey(task) || awaitingOperator(task) ? 'waiting for you' : ({running:'working', waiting:fixedSteps(task) ? 'working' : 'waiting for the machine', verifying:'checking the result', paused:'paused', complete:'done', abandoned:'stopped'})[status] ?? status;
// How the setup screen names a task's state, and why a task without its session cannot go on.
const taskState = (task, session, store) => awaitsDecision(task, session) || awaitingInferenceKey(task, session, store) || (session?.readiness_reason === aiSettingsChanged && nextAsksAi(task))
  ? 'waiting for you' : taskStatus(task.status, task);
const taskSessionEnded = 'This task’s session has ended. Its history stays here, but it cannot continue.';
const routineTask = task => ['running', 'waiting', 'verifying'].includes(task.status) && !awaitingAiKey(task) && !awaitingOperator(task);
const providerInvoiceDeadline = purchase => Math.floor(Date.parse(purchase.payment?.expires) / 1000) * 1000;
const invoiceDeadline = purchase => purchase.recovered_invoice_deadline_ms ?? purchase.invoice_deadline_ms ?? providerInvoiceDeadline(purchase);
const invoiceExpired = deadline => deadline <= Date.now();
const purchaseStatus = purchase => ({
  approved: "Purchase approved; the machine hasn't been ordered yet. Press Create the server to order it.",
  registration_uncertain: 'Waiting to confirm that the provider saved the access key. The page will check before continuing.',
  registered: 'Access key saved; preparing the machine order.',
  create_uncertain: purchase.confirmation_message,
  email_verification: 'Waiting for the machine provider to confirm your email address.',
  initial_invoice: 'Machine ordered. Review the price for the first period.',
  invoice_uncertain: purchase.confirmation_message,
  payment_readiness: purchase.payment?.is_paid ? 'Payment received; the provider is starting the machine.'
    : invoiceExpired(invoiceDeadline(purchase)) ? 'This invoice has expired. Press “Check now” if you already paid.'
    : 'Waiting for payment of the machine invoice.',
  handed_off: 'Machine ready.',
  terms_changed: 'The price or setup changed. Review the updated plan before approving it.'
})[purchase.phase] ?? 'Purchase status is unavailable. Open Details for the saved information.';
const pauseMessages = new Map();
const pauseGroup = (reasons, message) => reasons.forEach(reason => pauseMessages.set(reason, message));
pauseGroup(['unknown task', 'stale or ended task', 'task ended'], reason => `This task is no longer available to continue. Review this saved reason: ${shortLine(reason, 160)}`);
pauseGroup(['task encoding', 'task credential boundary', 'task result encoding', 'task result publication'], 'The page could not safely read or show this task. Unlock again; if it stays paused, keep the saved details for help.');
pauseGroup(['protected output unavailable', 'job output hex', 'output key collision after protection', 'redaction marker cannot exclude held credentials'], 'The page could not safely check the result for secrets, so it was withheld. Unlock again; if it stays paused, keep the saved details for help.');
pauseGroup(['session credential has no response scan representation', 'held credential derivation refused'], 'The page could not check results against its held credentials. Unlock again before Resume.');
pauseGroup(['locked', 'response requires an unlocked seed'], 'The page is locked. Unlock it to continue.');
pauseGroup(['missing pending job', 'missing pending identity', 'task has no pending job', 'no committed job evidence', 'job outcome is not trustworthy', 'pending task has no proposal', 'missing job exit', 'missing verification record', 'verification job mismatch'], reason => `The page cannot establish what happened to the earlier command. Review this saved reason before deciding how to continue: ${shortLine(reason, 160)}`);
pauseGroup(['resolved target differs from task machine', 'fresh authority must bind only the task machine'], 'The connection points to a different machine. Restore the original machine connection before Resume.');
pauseGroup(['resolved relay, host and user are required before Resume'], 'The machine connection is incomplete. Supply its relay, address and login name before Resume.');
pauseGroup(['trusted host pin missing; configure it before Resume'], 'The machine’s trusted host key is missing. Configure it before Resume.');
pauseGroup(['committed job record differs from its intent and cannot checkpoint; pending identity retained for inspection; to configure, Stop task; remote effects and command holds remain'], reason => `The saved result does not match the command that was sent. Saved reason: ${shortLine(reason, 160)}. Review this reason and use Stop task before changing the setup. Earlier commands may still run.`);
pauseGroup(['session authority belongs to another task; use the task’s original session'], 'This connection belongs to a different task. Restore this task’s original session before Resume.');
pauseGroup(['proposal approval pending; review the open requirements card and approve explicitly or reject before Resume'], 'The setup needs your decision. Review the requirements card, then approve or reject it.');
pauseGroup(['original session requires acceptance of Acting on a goal with no brief'], 'This session still needs your approval to act on a goal without a brief. Review and accept that choice before Resume.');
pauseGroup(['sessions ended', 'no live session', 'session ended', 'goal requires a live session'], 'The session has ended or is unavailable. This task needs its original active session to continue.');
pauseGroup(['reconciliation or verification required after suspension'], 'The page must check the saved session after the interruption. Unlock again before Resume.');
pauseGroup(['session cap exhausted'], 'The session’s spending limit has been reached. Review its budget before continuing.');
pauseGroup(['session expired'], 'The session has expired. Review the session controls before continuing.');
pauseGroup(['incompatible issuer usage', 'incompatible or missing issuer acceptance'], 'The saved spending approval cannot be used. Review the session’s spending approval before continuing.');
pauseGroup(['clock uncertain; verification required', 'clock evidence out of range'], 'The page cannot rely on its clock. Use the clock check before Resume.');
pauseGroup(['invalid spend', 'invalid spend exponent', 'invalid nonnegative spend', 'spend scale', 'unsupported spend precision'], reason => `The page could not read the spending amount safely. Review this saved reason before continuing: ${shortLine(reason, 160)}`);
pauseGroup(['recorded job is running; Resume inspects it again'], 'The earlier command is still running. Resume checks it again without running it twice.');
pauseGroup(['inspecting the recorded job; collection may wait for completion; an active collection must finish or be interrupted before Resume'], 'Checking the earlier command; nothing to press.');
pauseGroup(['task paused: diagnostic protection failed; inspect authority and configuration before Resume'], 'The page could not safely show why it stopped. Check the session and connection settings before Resume.');
pauseGroup(['recorded job output requires protection before checkpoint', 'verification excerpt requires protection before checkpoint'], 'The page could not safely save the command result. Unlock again before Resume; the earlier command will be checked without running it twice.');
pauseGroup(['task revision exhausted'], 'This task has reached its saved-update limit and cannot continue. Keep its details for help.');
pauseGroup(['Installation declaration rejected; Resume to request another proposal.'], 'You rejected the proposed requirements. Resume asks the AI for a new proposal.');
pauseGroup(['Handed over with findings'], 'The work was handed over, but the checks below differ from the setup you approved. Review them before you continue.');
pauseGroup(['Findings unknown until a complete re-check'], 'The checks did not finish. Check the connection and the server, then tap Prepare complete re-check and Resume.');
pauseGroup(['journal refused', 'AES-GCM refused the record','move: FileSystemHandle.move() is not available'], 'The browser could not safely save the result. Reopen and unlock this page before Resume; the earlier command will be checked without running it twice.');
const plainPause = reason => {
  if (!reason) return '';
  const verdict = 'Findings unknown until a complete re-check. ';
  if (reason.startsWith(verdict)) return verdict + plainPause(reason.slice(verdict.length));
  const problem = connectionProblem(reason);
  if (problem) return problem.text;
  const checkpoint = 'recorded result could not be checkpointed: ';
  if (reason.startsWith(checkpoint)) {
    const cause = reason.slice(checkpoint.length);
    return pauseMessages.has(cause) ? plainPause(cause) : 'The browser could not safely save the result. Reopen and unlock this page before Resume; the earlier command will be checked without running it twice.';
  }
  if (pauseMessages.has(reason)) {
    const message = pauseMessages.get(reason);
    return typeof message === 'function' ? message(reason) : message;
  }
  const found = diagnose({reason});
  if (found?.id === 'disk-out') return `${found.title} ${found.cause} ${found.next.doc}`;
  const machineCheck = reason.match(/^Checked the machine at (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z): it has no record of this command\. /);
  if (machineCheck) return `Checked the machine at ${new Date(machineCheck[1]).toLocaleString()}: it has no record of this command.`;
  if (found && found.id !== 'unknown') return `${found.title} ${found.cause}`;
  if (/^collection returned no outcome for pending call \d+ job [0-9a-f]+; pending identity retained$/.test(reason)) return 'The earlier command’s result is not available yet. Resume checks it again without running it twice.';
  if (/^collection record identity mismatch for pending call \d+ job [0-9a-f]+; pending identity retained$/.test(reason)) return `The returned result does not match the earlier command. Saved reason: ${shortLine(reason, 160)}. Review this reason before Resume; the command will not be run twice.`;
  if (/^collection (?:recorded no record found|could not confirm whether the command reached the machine; Resume will check again without running it twice) for pending call \d+ job [0-9a-f]+; pending identity retained$/.test(reason)) return 'The page could not confirm whether the command reached the machine. Resume will check again without running it twice.';
  if (/^collection (?:failed for pending call|failed for pending call \d+ job|.* for pending call) /.test(reason)) return `The page could not establish the earlier command’s result. Saved reason: ${shortLine(reason, 160)}. Review this reason and check the connection before Resume; the command will not be run twice.`;
  // A plain sentence stays as written; a raw internal reason is not shown, and the task card's
  // details keep it for help.
  if (reason.length <= 300 && /^[A-Z][^;{}<>]*[.!?]$/.test(reason) && !/\b(?:harness|pending call|job [0-9a-f]{6,}|websocket)\b/i.test(reason)) return reason;
  return 'Farseed stopped this step for a reason it cannot explain yet. Resume checks it again without running anything twice.';
};
const sessionWait = reason => {
  if (reason === sessionKeyRequired) return 'Resupply the AI connection key to continue. The page can still collect the earlier command’s result.';
  if (reason === aiSettingsChanged) return 'Restore the earlier AI connection settings, or use Resume to approve the settings shown here. The page can still collect the earlier command’s result.';
  const plain = plainPause(reason);
  return plain !== reason ? plain : `This session needs a check before more work can run. Saved reason: ${shortLine(reason, 160)}. Review this reason and unlock again.`;
};
// A server's work session in the setup screen's words, for the notice on the AI screens. `needs`
// is whether it waits for the person. Undefined: no session is open and no work was cut off.
const describeWork = ({session, task}, store) => {
  const finished = !task || Boolean(task.verdict) || ['complete', 'abandoned'].includes(task.status);
  if (!session) {
    return finished ? undefined : {state: 'ended', needs: true, reason: [plainPause(task.pause_reason), taskSessionEnded].filter(Boolean).join(' ')};
  }
  // A key is missing only when the next step asks the AI and credit cannot make one.
  const keyNeeded = !fixedSteps(task) && !(session.credit_backed && store.credit?.can_start) &&
    (!task || !routineTask(task) || awaitingInferenceKey(task, session, store));
  const wait = task && finished || (session.readiness_reason === sessionKeyRequired && !keyNeeded) ? undefined : session.readiness_reason;
  const asked = !task ? '' : awaitingAiKey(task) ? 'Create the AI key.' : awaitingOperator(task) ? shortLine(task.operator_question?.purpose, 160) : '';
  return {
    state: task ? taskState(task, session, store) : 'open',
    needs: Boolean(wait) || Boolean(task && !finished && !routineTask(task)),
    reason: [asked, plainPause(task?.pause_reason), wait && sessionWait(wait)].filter(Boolean).join(' '),
  };
};
const commandResultWord = result => {
  const content = result?.content ?? result;
  if (content?.outcome === 'unknown') return 'result unknown';
  if (content?.outcome === 'still_running' || content?.record?.kind === 'background' || content?.job_record?.record?.kind === 'background') return 'still running in the background';
  if (Number.isInteger(content?.exit_status)) return content.exit_status === 0 ? 'finished' : `failed with code ${content.exit_status}`;
  return content?.running === true ? 'still running' : 'result unknown';
};
const checkSummary = (check, outcome) => {
  if (outcome?.content?.outcome === 'still_running') return `Check: ${commandSummary(check.command)} — still running in the background`;
  const service = check.command.match(/^systemctl is-(active|enabled) -- '([^']+)'\.service$/);
  if (service) {
    const [, kind, name] = service;
    const observation = check.observation;
    const value = observation?.kind === (kind === 'active' ? 'running' : 'enabled') && typeof observation.value === 'boolean' ? observation.value : null;
    return `Check: ${name} ${kind === 'active' ? 'is running' : 'starts at boot'} — ${value === null ? 'result unknown' : value ? 'yes' : 'no'}`;
  }
  if (check.command === 'ss -H -n -l -t -u') {
    const observation = check.observation;
    if (observation?.kind !== 'sockets' || !Array.isArray(observation.value)) return 'Check: listening ports — result unknown';
    const groups = [];
    for (const proto of ['tcp', 'udp']) {
      const ports = new Map();
      for (const socket of observation.value.filter(socket => socket.proto === proto)) {
        const local = /^127\./.test(socket.address) || socket.address === '::1';
        ports.set(socket.port, (ports.get(socket.port) ?? true) && local);
      }
      const external = [...ports].filter(([, local]) => !local).map(([port]) => port).sort((a, b) => a - b);
      const local = [...ports].filter(([, local]) => local).map(([port]) => port).sort((a, b) => a - b);
      if (external.length || local.length) groups.push(`${proto.toUpperCase()} ${external.join(', ')}${local.length ? `${external.length ? ' (plus ' : ''}local-only ${local.join(', ')}${external.length ? ')' : ''}` : ''}`);
    }
    return `Check: listening ports — ${groups.join('; ') || 'none'}`;
  }
  return `Check: machine setup — ${check.exit_status === 0 ? 'finished' : check.exit_status == null ? 'result unknown' : `failed with code ${check.exit_status}`}`;
};
const showCheckReport = (parent, report) => {
  const result = report.status === 'still running in the background' ? report.status : report.status === 'not run' ? 'not run' : report.exit_status == null
    ? (['queued', 'attempted', 'pending'].includes(report.status) ? 'waiting' : 'result unknown')
    : report.exit_status === 0 ? 'ran without an error (exit 0)' : `failed (exit ${report.exit_status})`;
  paragraph(parent, `${commandSummary(report.command)} — ${result}`);
  rawDetails(parent, report);
};
// Delivery reports carry the command as its exact bytes in lowercase hex; show it as text, or as unreadable.
const hexCommandText = hex => {
  if (typeof hex !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(hex)) return '';
  try { return new TextDecoder('utf-8', {fatal: true}).decode(Uint8Array.from(hex.match(/../g) ?? [], byte => parseInt(byte, 16))); }
  catch { return ''; }
};
const showDeliveryReport = (parent, report) => {
  paragraph(parent, `Command: ${commandSummary(hexCommandText(report.command))}`);
  paragraph(parent, `Exit status: ${report.terminal?.exit_status ?? report.evidence?.at(-1)?.exit_status ?? 'not recorded'}.`);
  for (const evidence of report.evidence ?? []) {
    paragraph(parent, `Result: ${shortLine(evidence.state?.replaceAll('_', ' ') ?? 'unknown')}; exit status: ${evidence.exit_status ?? 'not recorded'}.`);
    paragraph(parent, `Command match: ${{advisory_match: 'matches the saved command', finding: 'differs from the saved command', no_record: 'no command record'}[evidence.agreement] ?? 'unknown'}.`);
    if (evidence.stdout) paragraph(parent, `Output: ${shortLine(evidence.stdout, 320)}`);
    if (evidence.stderr) paragraph(parent, `Error output: ${shortLine(evidence.stderr, 320)}`);
  }
};
const readableFacts = (parent, value) => {
  const list = document.createElement('dl');
  for (const [key, item] of Object.entries(value)) {
    const label = document.createElement('dt'); label.textContent = key.replaceAll('_', ' ');
    const fact = document.createElement('dd');
    if (item !== null && typeof item === 'object' && Object.keys(item).length) readableFacts(fact, item);
    else fact.textContent = item === null ? 'None' : typeof item === 'object'
      ? (Array.isArray(item) ? 'Empty list' : key === 'limits' ? 'No caps (empty limits)' : 'Empty set') : String(item);
    list.append(label, fact);
  }
  parent.append(list);
};
const updateInferenceFacts = () => {
  for (const node of document.querySelectorAll('[data-inference-approval]')) {
    node.textContent = $('poc-endpoint').value ? `Inference endpoint: ${$('poc-endpoint').value}; model: ${$('poc-model').value}.` : 'No AI connection is set up.';
  }
};
for (const name of ['poc-endpoint', 'poc-model']) $(name).addEventListener('input', updateInferenceFacts);
// What a setup runs, what it lets answer and where it connects to, in the approval card's words.
const needText = (services, ports, outbound) => [
  ...services.map(e => `runs the ${e.name} service${e.scope.kind === 'user' ? ` for user ${e.scope.account}` : ''}`),
  ...ports.map(e => e.from === 'none' ? `${e.proto.toUpperCase()} port ${e.port} only from inside the machine` : `answers on ${e.proto.toUpperCase()} port ${e.port} ${e.from === 'any' ? 'for anyone' : 'for its peers (who can reach it is not checked)'}`),
  ...(Array.isArray(outbound) ? outbound.map(e => `may connect out ${e.host === 'any' ? '' : `to ${e.host} `}on ${e.proto.toUpperCase()} port ${e.port}`) : []),
];
// What proposed requirements add to the approved ones, when they only grow: undefined shows them whole.
const declarationAdditions = (approved, proposed) => {
  const grown = (before, after) => {
    if (JSON.stringify(before) === JSON.stringify(after)) return [];
    if (!Array.isArray(before) || !Array.isArray(after)) return undefined;
    const kept = before.map(entry => JSON.stringify(entry));
    const now = after.map(entry => JSON.stringify(entry));
    return kept.every(entry => now.includes(entry)) ? after.filter((_, index) => !kept.includes(now[index])) : undefined;
  };
  const parts = [[approved.services, proposed.services], [approved.listeners.inbound, proposed.listeners.inbound],
    [approved.listeners.outbound, proposed.listeners.outbound]].map(([before, after]) => grown(before, after));
  const rest = d => JSON.stringify({...d, services: null, listeners: {...d.listeners, inbound: null, outbound: null}});
  return parts.every(Boolean) && rest(approved) === rest(proposed) ? parts : undefined;
};
const additionPreview = (parent, more, d) => {
  const line = document.createElement('strong');
  line.textContent = `What this adds: ${needText(...more).join('; ')}.`;
  parent.append(line);
  paragraph(parent, 'At handover, the page checks the promised services and TCP ports of the whole server. Outgoing connections are listed but not checked.');
  rawDetails(parent, d, ['installation-candidate', parent.dataset.requirementsCard]);
};
const installationPreview = (parent, d) => {
  paragraph(parent, 'Installation preview. At handover, the page checks the promised services and TCP ports only.');
  const departures = document.createElement('strong');
  const extraPorts = Array.isArray(d.listeners.inbound) ? d.listeners.inbound.filter(e => !(e.proto === 'tcp' && e.port === 22 && e.from === 'any')) : [];
  const services = Array.isArray(d.services) ? d.services : [];
  const keyKind = kind => kind === 'public' ? 'a public key' : `${kind} key material`;
  const additions = [
    ...needText(services, extraPorts, d.listeners.outbound),
    ...(d.key_material.spendable === true ? ['may hold keys that can spend money'] : []),
    ...(Array.isArray(d.key_material.permitted) ? d.key_material.permitted.map(e => `${keyKind(e.kind)} at ${e.where}`) : []),
    ...(Array.isArray(d.default_credentials) ? d.default_credentials.map(e => `changes the default password for ${e}`) : [])
  ];
  departures.textContent = `What this setup adds beyond the basic machine: ${additions.join('; ') || 'nothing extra'}.`;
  parent.append(departures);
  if (d.listeners.inbound === 'unspecified') paragraph(parent, 'Incoming ports are not stated yet; handover is blocked.');
  else if (!d.listeners.inbound.length) paragraph(parent, 'No port is permitted to answer.');
  else if (d.listeners.inbound.some(e => e.proto === 'tcp' && e.port === 22 && e.from === 'any')) paragraph(parent, 'The basic machine also allows SSH connections on TCP port 22 from anyone.');
  paragraph(parent, 'All open TCP ports count, including ports used only inside the machine and ports that came with it. An unexpected port is a finding. An allowed port need not be in use. UDP ports are listed but not judged.');
  if (d.services === 'unspecified') paragraph(parent, 'Services are not stated yet; handover is blocked.');
  else if (!services.length) paragraph(parent, 'No service is promised.');
  else for (const e of services) paragraph(parent, e.lifecycle === 'running-at-delivery'
    ? `${e.name} must be running at handover. A restart may stop it.`
    : `${e.name} must be running and set to start at boot.`);
  if (d.listeners.outbound === 'unspecified') paragraph(parent, 'Outgoing connections are not stated yet; handover is blocked.');
  else if (!d.listeners.outbound.length) paragraph(parent, 'No restriction on outgoing connections is promised.');
  if (d.key_material.spendable === 'unspecified') paragraph(parent, 'Whether money keys are allowed is not stated yet; handover is blocked.');
  else if (d.key_material.spendable === false) paragraph(parent, 'Keys that can spend money are not allowed.');
  if (d.key_material.permitted === 'unspecified') paragraph(parent, 'Other expected keys are not stated yet; handover is blocked.');
  else if (!d.key_material.permitted.length) paragraph(parent, 'No other keys are expected. SSH access keys and application keys are counted separately.');
  paragraph(parent, Array.isArray(d.drift_checks) && !d.drift_checks.length ? 'No extra checks on later visits.' : 'Checks on later visits are not stated.');
  paragraph(parent, Array.isArray(d.required) && !d.required.length ? 'No extra checks at handover.' : 'Extra handover checks are not stated.');
  if (d.default_credentials === 'none' || Array.isArray(d.default_credentials) && !d.default_credentials.length) paragraph(parent, 'No default passwords are listed to be changed.');
  else if (d.default_credentials === 'unspecified') paragraph(parent, 'Default passwords to change are not stated yet; handover is blocked.');
  paragraph(parent, 'This proof of concept does not check security hardening, SSH or local passwords, stored keys, later changes, outgoing restrictions or default password changes. It does not test a reboot.');
  paragraph(parent, 'Completion checks services and TCP listeners and visits each handed-over address once to see that it asks for sign-in. Differences leave the task paused as Handed over with findings. Incomplete reads leave Findings unknown until a complete re-check.');
  rawDetails(parent, d, ['installation-candidate', parent.dataset.requirementsCard]);
};
const renderDeclaration = (parent, d) => {
  paragraph(parent, `Delivery declaration version ${d.version}.`);
  const list = (label, value, empty, entry) => {
    if (value === 'unspecified') paragraph(parent, `${label}: unspecified (not stated).`);
    else if (!value.length) paragraph(parent, `${label}: explicit empty set; ${empty}.`);
    else for (const e of value) paragraph(parent, `${label}: ${entry(e)}.`);
  };
  list('Inbound listeners', d.listeners.inbound, 'no listener may be present', e => `${e.proto} port ${e.port} from ${e.from}`);
  list('Outbound restrictions', d.listeners.outbound, 'no restriction declared', e => `${e.proto} host ${e.host} port ${e.port}`);
  list('Services', d.services, 'no service obligation declared', e => `${e.name}, ${e.scope.kind}${e.scope.kind === 'user' ? ` account ${e.scope.account}` : ' (no account)'}, ${e.lifecycle === 'running-at-delivery' ? 'running at delivery' : 'enabled and survives reboot'}`);
  paragraph(parent, `Spendable tenant material: ${d.key_material.spendable === 'unspecified' ? 'unspecified (not stated)' : d.key_material.spendable ? 'permitted' : 'forbidden'}.`);
  list('Permitted tenant material', d.key_material.permitted, 'no tenant material may be present; application secrets are classified separately', e => `${e.kind} at ${e.where}`);
  for (const [label, value, empty] of [['Drift checks on re-entry', d.drift_checks, 'no re-entry checks declared'], ['Required checks', d.required, 'no delivery checks declared']]) {
    if (value === 'unspecified') paragraph(parent, `${label}: unspecified (not stated).`);
    else if (!value.length) paragraph(parent, `${label}: explicit empty set; ${empty}.`);
    else { paragraph(parent, label); for (const entry of value) readableFacts(parent, entry); rawDetails(parent, value, ['declaration', parent.dataset.machine, label]); }
  }
  if (d.default_credentials === 'none') paragraph(parent, 'Default credentials: none.');
  else list('Default credentials to change', d.default_credentials, 'none declared', e => e);
};
const renderEndedSessions = (section, machine, count, store) => {
  if (!count || store.lifecycle_state === 'ended') return;
  const details = detailFold(section, `${count} earlier sessions ended. Their approvals can no longer be used.`, ['ended-sessions', machine]);
  details.dataset.endedSessions = machine;
  const available = sessionHistoryAvailable(store);
  const state = endedSessions.get(machine);
  const choose = page => {
    readEndedSessions(machine, page);
    render(store, true);
  };
  details.open = available && (rawFoldChoices.get(details.dataset.foldKey) ?? false);
  if (!details.open) {
    endedSessions.delete(machine);
  } else {
    if (!state) readEndedSessions(machine, 0);
    if (state?.error) paragraph(details, 'Earlier sessions could not be shown. Close and reopen to try again.');
    else if (!state?.sessions) paragraph(details, 'Loading earlier sessions…');
    for (const session of state?.sessions ?? []) {
      paragraph(details, 'An earlier session ended. Its approvals can no longer be used.');
      const raw = rawDetails(details, session, ['ended-session', session.identity]);
      const key = JSON.stringify(['ended-session', session.identity]);
      raw.dataset.foldKey = key;
      raw.open = rawFoldChoices.get(key) ?? endedSessionFolds.get(key) ?? false;
      rawFoldChoices.set(key, raw.open);
      raw.querySelector('summary').addEventListener('click', () => endedSessionFolds.set(key, !raw.open));
      raw.addEventListener('toggle', () => {
        if (raw.isConnected) endedSessionFolds.set(key, raw.open);
      });
    }
    const pages = Math.ceil(count / sessionHistoryPageSize);
    if (state && pages > 1) {
      paragraph(details, `Page ${state.page + 1} of ${pages}`);
      for (const [offset, label] of [[-1, 'Previous page'], [1, 'Next page']]) {
        const button = document.createElement('button');
        const page = state.page + offset;
        button.type = 'button';
        button.dataset.sessionHistoryPage = String(page);
        button.textContent = label;
        button.disabled = page < 0 || page >= pages;
        button.addEventListener('click', () => choose(page));
        details.append(button);
      }
    }
  }
  details.addEventListener('toggle', () => {
    if (!details.isConnected) return;
    const changed = details.open
      ? sessionHistoryAvailable(store) && !endedSessions.has(machine)
      : endedSessions.delete(machine);
    if (changed) {
      render(store, true);
    }
  });
};
// Reuse unpressed decision controls until their proposal or session authority changes.
const requirementsCardInputs = new WeakMap();
const renderRequirementsCard = (session, store, previous) => {
  const pending = session.pending_requirements;
  const inputs = JSON.stringify([pending, session.bound_set, session.session_state,
    store.lifecycle_generation, store.lifecycle_state]);
  const cached = requirementsCardInputs.get(previous);
  if (cached?.inputs === inputs && cached.worker === worker && cached.generation === worker?.generation
      && !previous.querySelector('button:disabled')) return previous;
  const sender = snapshotWorker();
  const approval = document.createElement('section');
  approval.dataset.requirementsCard = session.identity;
  const approved = session.goal?.template === standardSetup && pending.proposal.kind === 'declaration'
    ? (store.setup ?? []).find(row => row.entry?.machine === pending.proposal.machine)?.declaration : undefined;
  const more = approved && declarationAdditions(approved, pending.proposal.declaration);
  if (session.goal?.template === standardSetup) {
    const need = document.createElement('strong');
    need.textContent = more ? 'This is what the new tools need beside what you approved before.' : 'This is what the standard setup needs.';
    approval.append(need);
    paragraph(approval, more ? 'What you approved for this server before stays as it is.' : 'You approve it once. Ports that were already open on this server are listed as they are now. On Arch Linux the server’s own packages may be brought up to date first.');
  } else paragraph(approval, `Approve intended requirements for ${pending.proposal.machine}. These are proposed requirements, not measured results.`);
  if (more) additionPreview(approval, more, pending.proposal.declaration);
  else if (pending.proposal.kind === 'declaration') installationPreview(approval, pending.proposal.declaration);
  else paragraph(approval, 'Tighten this machine from single-purpose to multi-tenant. It must remain bound alone and cannot hold spendable or private tenant material.');
  for (const [decision, text] of [['approve', 'Approve these requirements'], ['reject', 'Reject these requirements']]) {
    const button = document.createElement('button');
    button.type = 'button';
    button.dataset.requirementsDecision = decision;
    button.textContent = text;
    button.addEventListener('click', () => {
      if (button.disabled || !approval.isConnected) return;
      for (const b of approval.querySelectorAll('button')) b.disabled = true;
      if (!navigator.onLine) return holdTap(sender, { kind: 'requirements', session: session.identity, machine: pending.proposal.machine, candidate: pending.candidate, approve: decision === 'approve' });
      sender.postMessage({ requirements_answer: { session: session.identity, machine: pending.proposal.machine, candidate: pending.candidate, decision } });
    });
    approval.append(button);
  }
  requirementsCardInputs.set(approval, {inputs, worker, generation: worker?.generation});
  return approval;
};
// A machine's reinstall approvals and its installation: shown with a short setup row too, because
// a withdrawal is offered here.
const renderReinstalls = (section, name, store, worker) => {
  for (const approval of (store.reinstall_approvals ?? []).filter(a => a.entry === name)) {
    paragraph(section, `Dedicated reinstall reset ${approval.reset}: ${approval.state}; rendering session ${approval.session}.`);
    if (approval.state === 'no longer usable') paragraph(section, 'Approve again in this session to proceed; the new reset requires a newer rescue activation and a confirming read.');
    if (approval.withdrawal_offer) {
      paragraph(section, 'A standing destructive reinstall disposition still opens the installation through its own reset. Withdrawal of this approval does not withdraw that disposition. An eligible approved reset can run while hidden; there is no guaranteed withdrawal interval.');
      const withdraw = document.createElement('button');
      withdraw.type = 'button'; withdraw.dataset.withdrawReinstall = String(approval.approval);
      withdraw.textContent = `Withdraw approval for ${approval.reset}`;
      withdraw.addEventListener('click', () => { withdraw.disabled = true; worker.postMessage({ withdraw_reinstall: { approval: approval.approval, reset: approval.reset, entry: approval.entry } }); });
      section.append(withdraw);
    }
  }
};
const renderInstallation = (section, name, store) => {
  const installation = (store.installations ?? []).find(i => i.machine === name);
  if (installation) paragraph(section, `Installation: ${installation.installation}.`);
};
const renderSetup = (store) => {
  const previousRequirements = new Map([...document.querySelectorAll('[data-requirements-card]')]
    .map(card => [card.dataset.requirementsCard, card]));
  const worker = snapshotWorker();
  const slot = $('setup');
  const facts = $('setup-facts');
  if (store.state === 'unlocked') {
    for (const card of document.querySelectorAll('[data-goal-card]')) {
      const fields = [...card.querySelectorAll('textarea, input')].filter(field => !field.dataset.pocDeclaration);
      setupDrafts.set(card.dataset.goalCard, fields.map(field => field.value));
    }
    if (Array.isArray(store.sessions)) {
      const live = new Set(store.sessions.filter(session => session.session_state !== 'ended').map(session => session.identity));
      for (const identity of setupDrafts.keys()) if (!live.has(identity)) setupDrafts.delete(identity);
    }
  }
  slot.replaceChildren();
  $('task-setup').replaceChildren();
  slot.hidden = store.state !== 'unlocked' || store.seed_backup_stage !== 'inactive';
  facts.replaceChildren(); facts.hidden = slot.hidden;
  // Approval facts and their press stay together; accepted prices remain openable.
  if (!slot.hidden && store.setup?.length) $('step-machine-fold').append(facts);
  else slot.append(facts);
  if (slot.hidden) return;
  const addEnd = identity => {
    const end = document.createElement('button');
    end.type = 'button'; end.textContent = 'End session'; end.dataset.endSession = identity;
    end.addEventListener('click', () => { end.disabled = true; worker.postMessage({task: {action: 'end-session', session: identity}}); });
    const binding = [...(store.sessions ?? []), ...(store.endable_sessions ?? [])].find(session => session.identity === identity);
    const controls = document.createElement('div');
    controls.dataset.workMachine = binding?.bound_set?.[0] ?? '';
    paragraph(controls, `Session for ${(binding?.bound_set ?? []).join(', ')}.`);
    rawDetails(controls, {session: identity}, ['session-control', identity]);
    controls.append(end);
    $('session-controls').append(controls);
  };
  if (store.lifecycle_state === 'reconciling') {
    for (const session of store.endable_sessions ?? []) {
      paragraph($('session-controls'), `Checking the saved session for ${session.bound_set.join(', ')}.`);
      addEnd(session.identity);
    }
    return;
  }
  // In a long list an idle machine's row is short: its full row arrives with its delivery details.
  const approved = (store.setup ?? []).map(row => row.summary ? keptDelivery(row.entry.machine)?.setup ?? row : row);
  const short = approved.filter(row => row.summary);
  const entries = approved.length ? approved.filter(row => !row.summary && row.entry.vendor !== 'provisiond').map(m => m.entry) : store.setup_offer ?? [];
  if (!approved.length && !entries.length) return;
  // A server of a prepaid balance has its price, its time and its end on its own page.
  if (entries.length || short.length) {
    paragraph(facts, approved.length ? 'Approved setup' : 'Approve the setup');
    const purchase = Boolean(store.procurement?.phase || earlierPurchaseCount(store.procurement));
    if (!purchase) paragraph(facts, "Prices are fixture data, not a vendor's price.");
    for (const entry of entries) {
      const billing = entry.cost.period.billing;
      const period = billing ? `${billing.count} ${billing.interval}` : entry.cost.period;
      paragraph(facts, `${entry.machine}: ${entry.vendor}; ${entry.product}; ${entry.region}; ${entry.cost.amount} ${entry.cost.unit} per ${period}.`);
    }
    if (short.length) paragraph(facts, `${short.length} more saved machine${short.length === 1 ? '' : 's'}: open a machine’s delivery details to see its approved setup.`);
    else if (!purchase) {
      const monthly = entries.reduce((sum, entry) => sum + BigInt(entry.cost.amount), 0n);
      paragraph(facts, `Setup total: ${monthly} sat per month; ${monthly * 12n} sat per year.`);
    }
    paragraph(facts, 'Each machine will be bound alone in its own session.');
    paragraph(facts, purchase ? 'The purchase card records the approved billing interval and currency. App Lock and Stop task do not cancel the VM or its billing. Payment remains external, and this page does not change automatic renewal.' : "Recurring means each machine is billed by its vendor every month from the moment it is created until it is destroyed or abandoned, whether or not setup finishes. Farseed never pays for a machine and cannot stop a vendor's billing; only you can.");
  }
  if (!approved.length) {
    if (store.lifecycle_state === 'ended') return;
    const button = document.createElement('button');
    button.type = 'button';
    button.id = 'tau-setup-approve';
    button.textContent = 'Approve setup';
    button.addEventListener('click', () => {
      button.disabled = true;
      worker.postMessage({ setup_approve: true });
    });
    slot.append(button);
    return;
  }
  for (const machine of approved) {
    const section = document.createElement('section');
    section.dataset.machine = section.dataset.workMachine = machine.entry.machine;
    paragraph(section, `Machine: ${machine.entry.machine}.`);
    if (machine.summary) {
      // An idle machine in a long list: no session, nothing to answer, and its setup on demand.
      paragraph(section, 'Approved setup is saved. Show its delivery details to see it.');
      renderDelivery($('task-setup'), machine.entry.machine, store);
      renderReinstalls(section, machine.entry.machine, store, worker);
      renderInstallation(section, machine.entry.machine, store);
      const earlier = earlierSessionCount(machine);
      renderEndedSessions(section, machine.entry.machine, earlier, store);
      (earlier && store.lifecycle_state !== 'ended' ? $('task-setup') : slot).append(section);
      continue;
    }
    rawDetails(section, {family: machine.family, index: machine.index}, ['machine', machine.entry.machine, 'identity']);
    if (machine.class === null) {
      paragraph(section, `Machine class for ${machine.entry.machine}.`);
      askClass(section, machine.entry.machine, worker);
    } else if (machine.class_provenance === 'harness_default') {
      // ARC-36a: the conservative default needs no question; it is not an operator answer.
      paragraph(section, 'This machine is treated as possibly serving people you do not know, so it holds no spendable keys and is bound on its own.');
    } else {
      paragraph(section, machine.answer === 'no' ? 'This machine is for you and people you know.' : 'This machine may serve people you do not know.');
    }
    const access = machine.access;
    if (access) {
      paragraph(section, 'Machine access is approved.');
      rawDetails(section, access, ['machine', machine.entry.machine, 'access']);
    }
    if (machine.declaration) {
      paragraph(section, 'Approved setup requirements are saved.');
      rawDetails(section, machine.declaration, ['machine', machine.entry.machine, 'requirements']);
    }
    renderDelivery($('task-setup'), machine.entry.machine, store);
    renderReinstalls(section, machine.entry.machine, store, worker);
    if (machine.class_tightened === true) paragraph(section, 'Approved tightening: single-purpose to multi-tenant. The original class answer is retained.');
    renderInstallation(section, machine.entry.machine, store);
    const earlierSessions = earlierSessionCount(machine);
    renderEndedSessions(section, machine.entry.machine, earlierSessions, store);
    const session = (store.sessions ?? []).find(s => s.session_state !== 'ended' && s.bound_set.includes(machine.entry.machine));
    if (session) {
      paragraph(section, `Session open for ${session.bound_set.join(', ')}.`);
      rawDetails(section, {session: session.identity, state: session.inference_limits?.state ?? session.session_state}, ['session', session.identity]);
      if (session.readiness_reason) {
        paragraph(section, sessionWait(session.readiness_reason));
        rawDetails(section, {reason: session.readiness_reason}, ['session-wait', session.identity]);
      }
      if (!(store.tasks ?? []).some(task => task.start_session === session.identity && withoutAi(task))) paragraph(section, `AI connection selected for ${machine.entry.machine}.`);
      addEnd(session.identity);
      const limits = session.inference_limits;
      if (limits && !session.credit_backed) {
        paragraph(section, `Confirmed limit: ${(BigInt(limits.confirmed.cap_hundredths) / 100n)}.${String(BigInt(limits.confirmed.cap_hundredths) % 100n).padStart(2, '0')} ${limits.confirmed.unit}; lifetime ${limits.confirmed.lifetime_seconds / 60} minutes. No renewal; observed spend ${limits.observed_spend}. Unaccounted spend is not zero or refunded.`);
        paragraph(section, limits.original_expiry ? `Original requested expiry: ${new Date(limits.original_expiry * 1000).toISOString()} (UTC). All delays and hidden or frozen time consume this lifetime.` : 'Lifetime has not started.');
        if (limits.state === 'clock-withheld') paragraph(section, 'Clock validity unknown; verification required. The original expiry has not changed.');
      }
      if (limits?.state === 'clock-withheld' && !session.credit_backed) {
        if (session.goal) paragraph(section, session.goal.text);
        const verify = document.createElement('button');
        verify.type = 'button'; verify.dataset.verifyClock = session.identity;
        verify.textContent = 'Verify issuer clock';
        verify.addEventListener('click', () => { verify.disabled = true; worker.postMessage({ verify_clock: session.identity }); });
        section.append(verify); $('task-setup').append(section); continue;
      }
      const card = document.createElement('section');
      card.dataset.goalCard = session.identity;
      const started = (store.tasks ?? []).find(task => task.start_session === session.identity);
      if (!started) paragraph(card, 'Goal for this session');
      if (session.goal) {
        if (!started) {
          paragraph(card, session.goal.text);
          rawDetails(card, {source: session.goal.source, document_source: session.goal.document_source}, ['goal-source', session.identity]);
        }
        const accepted = (session.standing_modes ?? []).includes('Acting on a goal with no brief');
        if (started) {
          paragraph(card, 'See the task card for the goal and progress.');
        } else if (!accepted || !started) {
          paragraph(card, accepted ? 'Start was accepted. Continue with this same goal and machine.' : 'No brief is available.');
          paragraph(card, 'Acting on a goal with no brief');
          const start = document.createElement('button'); start.type = 'button'; start.textContent = 'Start session';
          start.dataset.startAcceptedGoal = session.identity;
          start.addEventListener('click', () => { start.disabled = true; worker.postMessage({goal_accept:{session:session.identity}}); });
          card.append(start);
        }
      } else {
        const words = document.createElement('textarea');
        words.dataset.goalText = '';
        words.setAttribute('aria-label', 'Your goal in your own words');
        const source = document.createElement('input');
        source.type = 'url';
        source.dataset.documentSource = '';
        source.setAttribute('aria-label', 'Optional document source (https URL)');
        [words.value, source.value] = setupDrafts.get(session.identity) ?? ['', ''];
        const enter = document.createElement('button');
        enter.type = 'button';
        enter.dataset.goalEnter = session.identity;
        enter.textContent = 'Set goal';
        enter.addEventListener('click', () => {
          const text = words.value;
          const document_source = source.value || null;
          words.value = source.value = '';
          enter.disabled = true;
          worker.postMessage({ goal: { session: session.identity, text, document_source } });
        });
        card.append(words, source, enter);
        for (const template of store.goal_templates ?? []) {
          const choice = document.createElement('section');
          paragraph(choice, 'Start from a template');
          paragraph(choice, template.text);
          const draft = goalTemplateDrafts.get(session.identity) ?? {options: {}, inputs: {}};
          goalTemplateDrafts.set(session.identity, draft);
          const values = templateControls(choice, template, draft);
          const choose = document.createElement('button');
          choose.type = 'button'; choose.textContent = template.name;
          choose.dataset.goalEnter = session.identity;
          choose.addEventListener('click', () => {
            choose.disabled = true; enter.disabled = true;
            worker.postMessage({goal: {session: session.identity, text: '', document_source: null, template: template.id, ...values()}});
          });
          choice.append(choose);
          card.append(choice);
        }
      }
      if (session.pending_requirements) card.append(renderRequirementsCard(session, store, previousRequirements.get(session.identity)));
      const outcome = goalOutcomes.get(session.identity);
      if (outcome) {
        const status = document.createElement('p');
        status.dataset.goalOutcome = session.identity;
        status.textContent = outcome.done === true ? 'Goal loop ended: done.'
          : outcome.unresolved === true ? 'Goal loop ended: inference request unresolved.'
          : outcome.refused ? `Goal loop ended: ${outcome.refused}.`
          : outcome.finished === true ? `Goal loop ended: inference request finished with status ${outcome.status}.`
          : 'Goal loop ended.';
        card.append(status);
      }
      section.append(card);
      const spend = session.unaccounted_spend;
      if (spend?.count) paragraph(section, `${spend.count} unresolved inference requests: unaccounted spend against cap ${spend.cap}.`);
      for (const label of session.standing_modes ?? []) paragraph(section, `Standing mode: ${label}.`);
    }
    else if (machine.class !== null && access && store.fixture_admission) {
      const inputs = startInputs(section, machine.entry.machine);
      const button = document.createElement('button');
      button.type = 'button';
      button.dataset.bind = machine.entry.machine;
      button.textContent = `Start session ${machine.entry.machine}`;
      button.addEventListener('click', () => {
        button.disabled = true;
        worker.postMessage({ bind: { machine: machine.entry.machine, inference_approval: store.fixture_admission, ...inputs() } });
      });
      paragraph(section, `Inference endpoint: ${store.fixture_admission.configuration.endpoint}; model: ${store.fixture_admission.configuration.model}.`);
      startDisclosure(section);
      section.append(button);
    }
    (session || earlierSessions && store.lifecycle_state !== 'ended' || (store.fixture_admission && machine.class !== null && access) ? $('task-setup') : slot).append(section);
  }
  if (store.lifecycle_state === 'ended') {
    for (const control of [...slot.querySelectorAll('button, input, textarea'), ...$('task-setup').querySelectorAll('button, input, textarea')]) control.remove();
  }
};

// Terminal results arrive individually so a large history cannot suppress a new result.
const renderCommandResult = (result) => {
  if ($('store').dataset.state !== 'unlocked') return;
  let slot = $('task-results');
  if (!slot) {
    slot = document.createElement('section'); slot.id = 'tau-task-results';
    $('task-progress').append(slot);
  }
  const card = document.createElement('section');
  card.dataset.commandResult = String(result.call);
  if (result.ai_key_renewal) {
    paragraph(card, `${result.step}: ${result.status}.`);
    const previous = slot.querySelector(`[data-command-result="${Number(result.call)}"]`);
    if (previous) previous.replaceWith(card); else slot.append(card);
    return;
  }
  if (result.optional_report) paragraph(card, 'Checks the AI wrote — not part of Delivered');
  paragraph(card, `Command ${commandResultWord(result)}.${result.historical ? ' This is a saved result; it does not allow any new action.' : ''}`);
  exitPill(card, result);
  const details = rawDetails(card, {call: result.call, job: result.job, exit_status: result.exit_status}, ['command-result', result.call]);
  details.hidden = false;
  for (const field of ['stdout', 'stderr']) outputStream(details, field, result[field] ?? '', result[`${field}_truncated`] === true);
  const previous = slot.querySelector(`[data-command-result="${Number(result.call)}"]`);
  if (previous) previous.replaceWith(card); else slot.append(card);
};

const taskDispositionDrafts = new Map();
// Download state contains status only, never bytes, paths entered by the operator, or URLs.
const fileDownloads = new Map();
const machineFileLists = new Map();
const fileKey = (task, offer) => JSON.stringify([task, offer]);
const fileActionsEnabled = () => taskDetailsStore?.state === 'unlocked' && !ceremony &&
  !['suspended', 'reconciling', 'ended'].includes(taskDetailsStore.lifecycle_state);
const fileRow = (id, offer) => id.startsWith('machine:')
  ? document.querySelector(`[data-machine-files="${CSS.escape(id.slice(8))}"] [data-file-offer="${CSS.escape(offer)}"]`)
  : document.querySelector(`[data-task="${CSS.escape(id)}"] [data-file-offer="${CSS.escape(offer)}"]`);
const updateFileRow = (row, task, file) => {
  const state = fileDownloads.get(fileKey(task, file.id));
  const button = row.querySelector('[data-file-download]');
  button.disabled = !!state?.pending || !fileActionsEnabled();
  button.textContent = task.startsWith('machine:') ? (state?.pending ? 'Downloading…' : 'Download')
    : state?.pending ? `Downloading ${file.label}…` : state?.error ? `Retry download ${file.label}` : `Download ${file.label}`;
  row.querySelector('[data-file-error]')?.remove();
  if (state?.error) {
    const error = paragraph(row, state.error === 'too-large' ? `${file.label} is larger than 1 MiB; it wasn't downloaded.` : state.error);
    error.dataset.fileError = '';
  }
};
const interruptFileDownloads = () => {
  for (const state of machineFileLists.values()) {
    if (state.pending) { state.pending = false; state.error = 'The file list was interrupted. Try again.'; }
  }
  for (const [key, state] of fileDownloads) {
    if (!state.pending) continue;
    state.pending = false; state.error = 'The download was interrupted. Try again.';
    const [task, offer] = JSON.parse(key);
    const row = fileRow(task, offer);
    if (row) updateFileRow(row, task, state.file);
  }
};
const receiveFileDownload = (data, current) => {
  const key = fileKey(data.id, data.offer);
  const state = fileDownloads.get(key);
  try {
    if (worker !== current || data.generation !== current.generation || document.visibilityState === 'hidden' ||
        !fileActionsEnabled() || !state?.pending || state.request !== data.request) return;
    if (data.error) state.error = data.error;
    else if (data.bytes instanceof Uint8Array && typeof data.filename === 'string') {
      const blob = new Blob([data.bytes], {type: 'application/octet-stream'});
      const url = URL.createObjectURL(blob);
      try {
        const anchor = document.createElement('a');
        anchor.href = url; anchor.download = data.filename;
        document.body.append(anchor); anchor.click(); anchor.remove();
      } finally { setTimeout(() => URL.revokeObjectURL(url), 0); }
    } else state.error = 'The download outcome is unknown. Try again.';
    state.pending = false;
    const row = fileRow(data.id, data.offer);
    if (row) updateFileRow(row, data.id, state.file);
  } catch {
    state.error = 'The download could not be saved. Try again.';
    state.pending = false;
    const row = fileRow(data.id, data.offer);
    if (row) updateFileRow(row, data.id, state.file);
  } finally {
    if (data.bytes instanceof Uint8Array) data.bytes.fill(0);
    delete data.bytes;
  }
};

const receiveMachineFileList = (data, current) => {
  const state = machineFileLists.get(data.machine);
  if (worker !== current || data.generation !== current.generation || document.visibilityState === 'hidden' ||
      !fileActionsEnabled() || !state?.pending || state.request !== data.request) return;
  state.pending = false;
  if (data.error) state.error = data.error;
  else state.listing = data.listing;
  render(taskDetailsStore, true);
};

const renderMachineFiles = (row, machine, enabled, worker) => {
  const section = document.createElement('section'); section.dataset.machineFiles = machine;
  const state = machineFileLists.get(machine);
  const list = document.createElement('button'); list.type = 'button';
  list.textContent = 'Get a file from this machine'; list.disabled = !enabled || !!state?.pending;
  list.addEventListener('click', () => {
    if (!fileActionsEnabled() || machineFileLists.get(machine)?.pending) return;
    const request = crypto.randomUUID();
    machineFileLists.set(machine, {pending: true, request});
    render(taskDetailsStore, true);
    worker.postMessage({machine_file_list: {machine, request}});
  });
  section.append(list);
  if (state) {
    paragraph(section, 'Files from your machine can be secret. Keep them in a password manager and delete the downloaded copy.');
    if (state.pending) paragraph(section, 'Listing files…');
    if (state.error) paragraph(section, state.error);
    if (state.listing) {
      if (!state.listing.files.length) paragraph(section, state.listing.empty_message);
      for (const entry of state.listing.files) {
        const file = {id: entry.name, label: entry.name};
        const item = document.createElement('div'); item.dataset.fileOffer = entry.name;
        paragraph(item, `${entry.name} (${entry.size} bytes)`);
        if (entry.size > 1048576) paragraph(item, 'too large to download');
        else {
          const id = `machine:${machine}`;
          const button = document.createElement('button'); button.type = 'button'; button.dataset.fileDownload = entry.name;
          button.addEventListener('click', () => {
            const key = fileKey(id, entry.name);
            if (!fileActionsEnabled() || fileDownloads.get(key)?.pending) return;
            const request = crypto.randomUUID();
            fileDownloads.set(key, {pending: true, request, file});
            updateFileRow(item, id, file);
            worker.postMessage({machine_file_download: {machine, name: entry.name, request}});
          });
          item.append(button); updateFileRow(item, id, file);
          if (!enabled) button.disabled = true;
        }
        section.append(item);
      }
      if (state.listing.truncated) paragraph(section, 'Only the first 32 files are shown.');
    }
  }
  row.append(section);
};

const deliveredHostKind = (hostname) => {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  if (host.endsWith('.onion')) return 'onion';
  const ipv4Kind = (parts) => {
    const [a, b, c] = parts;
    if (a === 10 || a === 172 && b >= 16 && b <= 31 || a === 192 && b === 168 || a === 100 && b >= 64 && b <= 127) return 'private';
    if (a === 0 || a === 127 || a >= 224 || a === 169 && b === 254 ||
        a === 192 && b === 0 && (c === 0 || c === 2) || a === 192 && b === 88 && c === 99 ||
        a === 198 && (b === 18 || b === 19 || b === 51 && c === 100) || a === 203 && b === 0 && c === 113) return 'other';
    return 'public';
  };
  if (host.startsWith('[') && host.endsWith(']')) {
    const ip = host.slice(1, -1);
    // URL.hostname has already normalized IPv6; expand it to classify the address bits.
    const [left, right] = ip.split('::');
    const before = left ? left.split(':') : [];
    const after = right ? right.split(':') : [];
    const words = [...before, ...Array(right === undefined ? 0 : 8 - before.length - after.length).fill('0'), ...after].map(word => parseInt(word, 16));
    if (words.length !== 8 || words.some(word => !Number.isInteger(word))) return 'other';
    if (words.slice(0, 5).every(word => word === 0) && words[5] === 0xffff) return ipv4Kind([words[6] >> 8, words[6] & 255, words[7] >> 8, words[7] & 255]);
    if ((words[0] & 0xfe00) === 0xfc00) return 'private';
    if ((words[0] & 0xe000) !== 0x2000 || words[0] === 0x2001 && (words[1] < 0x200 || words[1] === 0xdb8) ||
        words[0] === 0x2002 || words[0] === 0x3fff && words[1] < 0x1000) return 'other';
    return 'public';
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) return ipv4Kind(host.split('.').map(Number));
  if (!host || !host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return 'other';
  if (!host.includes('.') || ['.ts.net', '.local', '.internal', '.lan', '.home', '.home.arpa', '.localhost'].some(suffix => host.endsWith(suffix))) return 'private';
  if (['.invalid', '.test', '.example', '.arpa'].some(suffix => host.endsWith(suffix))) return 'other';
  return 'public';
};
const taskDeliveredUrls = (task) => {
  if (task.summary) return task.delivered_urls ?? [];
  const done = task.completed?.findLast(([, tool, outcome]) => tool.name === 'done' && outcome.content?.verification_required === true);
  return (done?.[1].arguments.urls ?? []).map(entry => ({...entry, notVisited: done[2].content.unvisited_urls?.find(skipped => skipped.url === entry.url)?.label}));
};
const renderDeliveredUrls = (parent, entries) => {
  if (!Array.isArray(entries) || entries.length > 8) return;
  const parsed = [];
  for (const entry of entries) {
    if (!entry || typeof entry.url !== 'string' || new TextEncoder().encode(entry.url).length > 2048 ||
        !/^https?:\/\//.test(entry.url) || /[\s\p{Cc}\\]/u.test(entry.url) ||
        entry.url.slice(entry.url.indexOf('://') + 3).split(/[/?#]/, 1)[0].includes('@') ||
        entry.label !== undefined && (typeof entry.label !== 'string' || !entry.label.trim() || !/^[\x20-\x7e]{1,48}$/.test(entry.label))) return;
    try {
      const url = new URL(entry.url);
      if (!url.hostname || url.username || url.password) return;
      parsed.push({url, text: entry.url, hostname: url.hostname, label: entry.label, notVisited: entry.notVisited});
    } catch { return; }
  }
  if (!parsed.length) return;
  const section = document.createElement('section');
  paragraph(section, 'Addresses to open the service:');
  for (const {url, text, hostname, label, notVisited} of parsed) {
    const row = document.createElement('p');
    if (label || notVisited) {
      const caption = document.createElement('span'); caption.textContent = notVisited ? `${notVisited}; not visited from the machine` : label;
      row.append(caption, document.createElement('br'));
    }
    const host = document.createElement('strong'); host.textContent = hostname;
    const anchor = document.createElement('a');
    anchor.dataset.deliveredUrl = ''; anchor.dataset.kind = deliveredHostKind(url.hostname);
    anchor.href = url.href; anchor.target = '_blank'; anchor.rel = 'noopener noreferrer';
    anchor.textContent = text;
    row.append(host, document.createElement('br'), anchor); section.append(row);
    if (label === 'T3 Code') paragraph(section, "If the machine isn't listed in T3 Code yet, pull down to refresh the list.");
  }
  parent.append(section);
};

const receiveTaskDetails = (data, current) => {
  if (worker !== current || document.visibilityState === 'hidden' || !taskDetailsAvailable(taskDetailsStore) ||
      data.generation !== undefined && data.generation !== current.generation) return;
  if (purchaseHistory?.request && purchaseHistory.request === data.request) {
    const details = $('purchase-history').querySelector('[data-purchase-history]');
    if (!details?.open || !sessionHistoryAvailable(taskDetailsStore)) return;
    const {page} = purchaseHistory;
    const count = earlierPurchaseCount(taskDetailsStore.procurement);
    const size = Math.min(purchaseHistoryPageSize, count - page * purchaseHistoryPageSize);
    const valid = !data.error && data.generation === current.generation &&
      data.history === 'purchases' && data.page === page && data.count === count &&
      Array.isArray(data.purchases) && data.purchases.length === size &&
      data.purchases.every(row => row && typeof row === 'object' && !Array.isArray(row));
    purchaseHistory = valid ? {page, purchases: data.purchases} : {page, error: true};
    renderPurchaseHistoryRows(details.lastElementChild, count);
    return;
  }
  const history = [...endedSessions].find(([, state]) => state.request && state.request === data.request);
  if (history) {
    if (!sessionHistoryAvailable(taskDetailsStore)) return;
    const [machine, {page}] = history;
    const count = earlierSessionCount(taskDetailsStore.setup?.find(row => row.entry?.machine === machine));
    const size = Math.min(sessionHistoryPageSize, count - page * sessionHistoryPageSize);
    const valid = !data.error && data.generation === current.generation &&
      data.machine === machine && data.page === page && data.count === count &&
      Array.isArray(data.sessions) && data.sessions.length === size &&
      new Set(data.sessions.map(session => session?.identity)).size === size &&
      data.sessions.every(session => typeof session?.identity === 'string' &&
        session.session_state === 'ended' && Array.isArray(session.bound_set) &&
        session.bound_set.length === 1 && session.bound_set[0] === machine);
    endedSessions.set(machine, valid ? {page, sessions: data.sessions} : {page, error: true});
    render(taskDetailsStore, true);
    return;
  }
  if (taskHistory?.request && taskHistory.request === data.request) {
    const {page} = taskHistory;
    const count = taskHistoryCount(taskDetailsStore);
    const size = Math.min(taskHistoryPageSize, count - page * taskHistoryPageSize);
    const supplied = new Set((taskDetailsStore.tasks ?? []).map(task => task.id));
    const valid = !data.error && data.generation === current.generation &&
      data.page === page && data.count === count && Array.isArray(data.tasks) && data.tasks.length === size &&
      new Set(data.tasks.map(task => task?.id)).size === size &&
      data.tasks.every((task, index) => task?.summary === true && typeof task.id === 'string' &&
        typeof task.machine === 'string' && !supplied.has(task.id) &&
        typeof task.creation_rank === 'string' && /^(?:[0-9a-f]{4} ){3}[0-9a-f]{4}$/.test(task.creation_rank) &&
        (index === 0 || newerTaskFirst(data.tasks[index - 1], task) < 0));
    taskHistory = valid ? {page, tasks: data.tasks} : {page, error: true};
    const focused = reportFocus()?.dataset.taskHistory;
    render(taskDetailsStore, true);
    if (focused) focusReport($('tasks').querySelector(`[data-task-history="${focused}"]`));
    return;
  }
  if (receiveTaskKeyDetails(data, current)) return;
  const entry = [...taskDetails].find(([, state]) => state.pending && state.request === data.request);
  if (!entry) return;
  const [id, state] = entry;
  state.pending = false;
  if (!data.error && data.id === id && data.task?.id === id && !data.task.summary &&
      !(data.task.revision < state.revision) && Number.isSafeInteger(data.holdings_stamp)) {
    state.task = data.task;
    state.holdings = data.holdings_stamp;
    observeHoldings(state.holdings);
  } else state.error = true;
  render(taskDetailsStore, true);
};

const readCommandHistory = (machine, reportRevision, offset = 0, revision, previous = []) => {
  const request = crypto.randomUUID();
  deliveryDetails.commands.set(machine, {request, reportRevision, offset, revision, previous});
  const cursor = offset === 0 ? {offset} : {offset, revision};
  snapshotWorker().postMessage({delivery_details: {machine, request, kind: 'commands', ...cursor}});
};

const receiveTaskKeyDetails = (data, current) => {
  const match = [...taskKeyDetails].find(([, details]) => details.request && details.request === data.request);
  if (!match) return false;
  const [id, details] = match;
  if (!sessionHistoryAvailable(taskDetailsStore) || !taskCardChoices.get(id)?.commands) {
    taskKeyDetails.delete(id);
    return true;
  }
  const valid = !data.error && data.history === 'key-metadata' && data.generation === current.generation &&
    data.id === id && data.machine === details.machine && data.revision === details.revision &&
    Array.isArray(data.keys) && advanceCommandHistoryCustody(data.custody_revision);
  taskKeyDetails.set(id, {keys: valid ? data.keys : []});
  render(taskDetailsStore, true);
  return true;
};

const receiveDeliveryDetails = (data, current) => {
  if (worker !== current || document.visibilityState === 'hidden' || suspended ||
      !taskDetailsAvailable(taskDetailsStore) ||
      data.generation !== undefined && data.generation !== current.generation) return;
  for (const [machine, state] of deliveryDetails.commands) {
    if (!state.request || state.request !== data.request) continue;
    const disclosure = document.querySelector(`[data-command-history="${CSS.escape(machine)}"] [data-delivery-details="commands"]`);
    if (disclosure?.getAttribute('aria-expanded') !== 'true') {
      deliveryDetails.commands.delete(machine);
      return;
    }
    const {offset, next, count, page_size, byte_limit, value, reports_revision} = data;
    // A new revision can be visible here before the next routine report.
    const valid = !data.error && data.generation === current.generation && data.kind === 'commands' &&
      data.machine === machine && Number.isSafeInteger(reports_revision) &&
      reports_revision >= (state.reportRevision ?? 0) &&
      (offset === 0 || offset === state.offset && reports_revision === state.revision) &&
      Number.isSafeInteger(count) && count >= offset &&
      Number.isSafeInteger(page_size) && page_size > 0 && Number.isSafeInteger(byte_limit) && byte_limit > 0 &&
      Array.isArray(value) && value.length <= page_size && (count === 0 || value.length > 0) &&
      offset + value.length <= count && next === (offset + value.length < count ? offset + value.length : null) &&
      value.every(row => row && typeof row === 'object' && !Array.isArray(row));
    if (valid && advanceCommandHistoryCustody(data.custody_revision, machine)) {
      deliveryDetails.commands.set(machine, {page: data, previous: offset === 0 ? [] : state.previous});
    } else {
      state.request = undefined;
      state.error = true;
    }
    render(taskDetailsStore, true);
    return;
  }
  for (const [machine, state] of deliveryDetails.entry) {
    if (!state.pending || state.request !== data.request) continue;
    state.pending = false;
    if (!data.error && data.machine === machine && data.kind === 'entry' &&
        data.value?.machine === machine && !data.value.summary && Number.isSafeInteger(data.holdings_stamp)) {
      state.value = data.value;
      state.holdings = data.holdings_stamp;
      observeHoldings(state.holdings);
    } else state.error = true;
    render(taskDetailsStore, true);
    return;
  }
};

const deliveryDetailsButton = (card, machine, label, store) => {
  const state = deliveryDetails.entry.get(machine);
  const button = document.createElement('button');
  button.type = 'button'; button.dataset.deliveryDetails = 'entry';
  button.textContent = state ? `Close ${label}` : `Show ${label}`;
  button.disabled = ['suspended', 'reconciling'].includes(store.lifecycle_state);
  button.addEventListener('click', () => {
    if (deliveryDetails.entry.has(machine)) {
      deliveryDetails.entry.delete(machine);
      deliveryDetails.commands.delete(machine);
    } else {
      const request = crypto.randomUUID();
      deliveryDetails.entry.set(machine, {request, pending: true});
      snapshotWorker().postMessage({delivery_details: {machine, request, kind: 'entry'}});
    }
    render(store, true);
  });
  card.append(button);
  if (state?.pending || state?.value && !keptDelivery(machine)) paragraph(card, `Opening ${label}…`);
  if (state?.error) paragraph(card, `These ${label} could not be shown.`);
};

const renderCommandHistory = (card, delivery, entry, machine, store) => {
  const state = deliveryDetails.commands.get(machine);
  const page = state?.page;
  const reports = document.createElement('section');
  reports.dataset.commandHistory = machine;
  // The label warns of an AI's own checks; on a machine where no AI ever replied there are none.
  const tasks = (store.tasks ?? []).filter(task => task.machine === machine);
  paragraph(reports, tasks.length && !taskHistoryCount(store) && tasks.every(withoutAi) ? 'Commands of the setup \u2014 not part of Delivered' : delivery.report_label);
  if (delivery.report_note) paragraph(reports, delivery.report_note);
  const reportRevision = entry.reports_revision;
  const count = page?.count ?? (delivery.reports_revision >= reportRevision ? delivery.reports_count : undefined);
  const button = document.createElement('button');
  button.type = 'button';
  button.dataset.deliveryDetails = 'commands';
  button.setAttribute('aria-expanded', String(Boolean(state)));
  button.textContent = `${state ? 'Close' : 'Show'} commands${Number.isSafeInteger(count) ? ` (${count})` : ''}`;
  button.disabled = !taskDetailsAvailable(store) || suspended || document.visibilityState === 'hidden';
  button.addEventListener('click', () => {
    if (deliveryDetails.commands.has(machine)) deliveryDetails.commands.delete(machine);
    else readCommandHistory(machine, reportRevision);
    render(store, true);
  });
  reports.append(button);
  card.append(reports);
  if (!state) return;

  const control = (action, label, handler) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.dataset.commandHistoryAction = action;
    button.textContent = label;
    if (!handler) button.setAttribute('aria-disabled', 'true');
    else button.addEventListener('click', handler);
    reports.append(button);
  };
  const read = (offset, revision, previous) => {
    readCommandHistory(machine, reportRevision, offset, revision, previous);
    render(store, true);
  };
  const {previous} = state;
  control('refresh', 'Refresh commands', () => read(page?.offset ?? state.offset,
    page?.reports_revision ?? state.revision, previous));
  if (state.request) {
    paragraph(reports, 'Loading commands…');
    // These stay focusable until the reply establishes which actions are available.
    control('previous', 'Previous', null);
    control('next', 'Next', null);
    return;
  }
  if (!page) {
    paragraph(reports, 'These commands could not be shown.');
    return;
  }
  if (previous.length) control('previous', 'Previous', () =>
    read(previous.at(-1), page.reports_revision, previous.slice(0, -1)));
  if (page.next !== null) control('next', 'Next', () =>
    read(page.next, page.reports_revision, [...previous, page.offset]));
  const range = page.count === 0 ? 'No commands recorded' :
    `Commands ${page.offset + 1}–${page.offset + page.value.length} of ${page.count}`;
  paragraph(reports, `${range} at the last read. Refresh to check for later evidence.`);
  for (const [index, report] of page.value.entries()) {
    if (report.withheld === 'size') paragraph(reports, 'This command record is too large to show.');
    else {
      showDeliveryReport(reports, report);
      const details = detailFold(reports, 'Hex and record details',
        ['delivery', machine, 'report', page.reports_revision, page.offset + index]);
      const raw = document.createElement('pre');
      raw.dataset.rawJson = '';
      raw.textContent = JSON.stringify(report, null, 2);
      details.append(raw);
    }
  }
};

function* visibleTasks(store, slot) {
  const tasks = store.tasks ?? [];
  yield* tasks;
  const count = taskHistoryCount(store);
  if (!count) return;
  const pages = Math.ceil(count / taskHistoryPageSize);
  const line = paragraph(slot, `${count} earlier tasks${taskHistory ? ` — page ${taskHistory.page + 1} of ${pages}` : ''}. `);
  line.dataset.taskHistoryCount = String(count);
  const control = (action, label, page, disabled = false) => {
    const button = document.createElement('button');
    button.type = 'button'; button.dataset.taskHistory = action;
    button.textContent = label; button.disabled = disabled || !taskDetailsAvailable(store);
    button.addEventListener('click', () => {
      if (page === null) taskHistory = undefined;
      else readTaskHistory(page);
      render(store, true);
      const next = $('tasks').querySelector(`[data-task-history="${action}"]`);
      focusReport(next && !next.disabled ? next : $('tasks').querySelector('[data-task-history]'));
    });
    line.append(button);
  };
  control('toggle', taskHistory ? 'Hide earlier tasks' : 'Show earlier tasks', taskHistory ? null : 0);
  if (taskHistory) {
    control('newer', 'Newer tasks', taskHistory.page - 1, taskHistory.page === 0);
    control('older', 'Older tasks', taskHistory.page + 1, taskHistory.page === pages - 1);
    if (taskHistory.request) paragraph(slot, 'Loading earlier tasks…');
    if (taskHistory.error) {
      paragraph(slot, 'Earlier tasks could not be shown.');
      control('retry', 'Try again', taskHistory.page);
    }
  }
  // An opened card stays rendered when paging away or folding the history.
  const earlier = new Map((taskHistory?.tasks ?? []).map(task => [task.id, task]));
  const supplied = new Set(tasks.map(task => task.id));
  for (const [id, opened] of taskDetails) {
    if (!supplied.has(id) && !earlier.has(id)) earlier.set(id, {id, summary: true, creation_rank: opened.rank});
  }
  yield* [...earlier.values()].sort(newerTaskFirst);
}
// These names follow the playbook's 12 steps of version 1.
const controlCenterLabels = {
  steps: {
    1: 'look at the machine',
    2: 'prepare the settings folder',
    3: 'apply the base system',
    4: 'create the keys',
    5: 'install the AI agent and its dashboard',
    6: 'let the agent install more later',
    7: 'install T3 Code',
    8: 'link T3 Code to your T3 account',
    9: 'set up private access (WireGuard)',
    10: 'set up Tor',
    11: 'write your two files',
    12: 'save everything and run the final check',
  },
  blocks: {Do: '', Wait: 'wait for the build', Check: 'check', Later: 'link later', R2: 'fix a problem (recovery)'},
};
const controlCenterOrigin = (task, id) => task.template === 'control-center@1' ? task.block_origins?.[id] : undefined;
const playbookCommand = origin => {
  if (!origin) return;
  if (origin.step === 0 && origin.block === 'R2') return controlCenterLabels.blocks.R2;
  const name = controlCenterLabels.steps[origin.step];
  const suffix = controlCenterLabels.blocks[origin.block];
  if (name && suffix !== undefined) return `step ${origin.step}, ${suffix || name}`;
};
const renewalDrafts = new Map();
// Servers whose next work the operator said needs its own AI key. The choice answers nothing.
const keyWork = new Set();
const aiKeyTerms = (cap, resetPeriod, expires) => resetPeriod === 'monthly'
  ? `limit ${cap} USD per calendar month, resets monthly at UTC month boundaries, no expiry`
  : `limit ${cap} USD, ${typeof expires === 'string' ? `expires ${expires}` : 'expires in 30 days'}`;
const renderAiKeyApproval = (card, task, session, store, worker, draftDecision) => {
  const requestCard = document.createElement('section');
  requestCard.dataset.aiKeyRequest = '';
  paragraph(requestCard, `Create an AI key for ${shortLine(task.proposal.tool.arguments.application, 64)} on this machine (${aiKeyTerms(task.ai_key_limit_usd, task.ai_key_reset_period, null)})?`);
  paragraph(requestCard, "Usage is paid from your inference balance. Resetting the limit adds no credit, pays no rent and charges no wallet. The key can read the account's usage history. It has no expiry and ends when the machine is destroyed or it is revoked.");
  paragraph(requestCard, "This key is for the operator's application and outlives this session. Lock, Stop task and End session do not revoke it.");
  const target = (store.poc_targets ?? []).find(target => target.machine === task.machine);
  const refusal = target?.ai_key_refusal;
  const needsClass = !refusal && target?.ai_key_needs_class_answer !== false;
  const unavailable = !session || ['suspended', 'reconciling', 'ended'].includes(store.lifecycle_state);
  let classAnswer;
  const sendDecision = (decision, answer) => {
    for (const control of requestCard.querySelectorAll('button')) control.disabled = true;
    if (draftDecision) { draftDecision(decision, answer); return; }
    worker.postMessage({task: {action: `ai-key-${decision}`, id: task.id, session: session.identity, call_id: task.proposal.call_id, revision: task.revision, ...(answer ? {machine_class_answer: answer} : {})}});
  };
  if (refusal) paragraph(requestCard, refusal);
  if (needsClass) {
    paragraph(requestCard, 'This key can spend your balance. A server that may serve people you do not know cannot hold one, and nobody has said yet who this server is for.');
    const question = paragraph(requestCard, classQuestion);
    question.dataset.machineClass = '';
    paragraph(requestCard, classHelp);
    for (const [answer, text] of [['only-me', 'No'], ['others-too', 'Yes'], ['not-sure', 'Not sure']]) {
      const button = document.createElement('button');
      button.type = 'button'; button.textContent = text; button.dataset.machineClassAnswer = answer;
      button.setAttribute('aria-pressed', 'false');
      button.disabled = unavailable;
      button.addEventListener('click', () => {
        if (answer !== 'only-me') { sendDecision('class', answer); return; }
        classAnswer = answer;
        button.setAttribute('aria-pressed', 'true');
        requestCard.querySelector('[data-ai-key-decision="create"]').disabled = unavailable;
      });
      requestCard.append(button);
    }
  }
  for (const [decision, text] of [...(refusal ? [] : [['create', 'Create key']]), ['decline', "Don't"]]) {
    const button = document.createElement('button');
    button.type = 'button'; button.textContent = text; button.dataset.aiKeyDecision = decision;
    button.disabled = unavailable || (decision === 'create' && needsClass);
    button.addEventListener('click', () => sendDecision(decision, decision === 'create' ? classAnswer : undefined));
    requestCard.append(button);
  }
  card.append(requestCard);
};
// Page-only choices and counters. Only newly appended entries are counted on a poll;
// no command text or protected output is retained across reports.
const taskCardChoices = new Map();
const taskProgressCounts = new Map();
const taskProgressOrigin = (task, progress) => controlCenterOrigin(task, task.proposal?.call_id) ?? progress.origin;
const taskProgress = task => {
  let progress = taskProgressCounts.get(task.id);
  if (!progress || progress.length > task.completed.length || progress.template !== task.template ||
      progress.length && task.completed[progress.length - 1]?.[0] !== progress.lastId) {
    progress = {length: 0, template: task.template, commands: 0, ran: 0, failed: 0, steps: new Map(), keys: [], answers: [], unknown: [], jobs: new Map()};
    taskProgressCounts.set(task.id, progress);
  }
  for (let index = progress.length; index < task.completed.length; index++) {
    const [id, tool, outcome] = task.completed[index];
    const word = commandResultWord(outcome);
    const origin = controlCenterOrigin(task, id);
    if (progress.lastFailure !== undefined && ['exec', 'done'].includes(tool.name)) progress.continued = true;
    if (id.startsWith('$verify-batch') && typeof outcome?.content?.refused === 'string') progress.refusedCheck = index;
    if (tool.name === 'exec') {
      if (origin && (controlCenterLabels.steps[origin.step] || origin.step === 0 && origin.block === 'R2')) {
        progress.origin = {step: origin.step, block: origin.block};
      }
      if (!id.startsWith('$before:') && !id.startsWith('$verify') && !id.startsWith('$report:')) {
        progress.ran++;
        if (word === 'finished' || word.startsWith('failed with code ')) progress.commands++;
        if (word.startsWith('failed with code ')) { progress.failed++; progress.lastFailure = index; progress.continued = false; }
      }
      if (origin && controlCenterLabels.steps[origin.step]) {
        progress.step = origin.step;
        progress.steps.set(origin.step, {index, done: (['Check', 'Later'].includes(origin.block) || origin.step === 1 && origin.block === 'Do') && word === 'finished'});
      }
    }
    if (tool.name === 'ask_operator' && typeof outcome.answer === 'string') progress.answers.push(index);
    if (tool.name === 'request_ai_key') progress.keys.push({index, step: origin?.step ?? progress.step});
    if (outcome?.content?.outcome === 'unknown' && outcome.content.disposition) progress.unknown.push(index);
    if (outcome?.content?.job && !progress.jobs.has(outcome.content.job)) progress.jobs.set(outcome.content.job, index);
  }
  progress.length = task.completed.length;
  progress.lastId = task.completed.at(-1)?.[0];
  return progress;
};
const taskKeyNote = (parent, tool, outcome) => {
  const created = outcome?.content?.status === 'created';
  const declined = outcome?.content?.status === 'declined';
  const application = shortLine(tool.arguments.application, 64);
  const note = document.createElement('span');
  note.textContent = outcome?.content?.outcome === 'unknown' ? `The AI key placement for ${application} has an unknown outcome.` : created ? `Created an AI key for ${application} on this machine (${aiKeyTerms(outcome.content.limit_usd, outcome.content.reset_period, outcome.content.expires)})` : declined ? `Didn't create an AI key for ${application}.` : `Couldn't create an AI key: ${shortLine(outcome?.content?.reason ?? 'the outcome is unavailable', 160)}.`;
  parent.append(note);
};
const taskCardButton = (card, task, choices, field, label, store) => {
  const button = document.createElement('button');
  button.type = 'button'; button.textContent = `${choices[field] ? 'Hide' : 'Show'} ${label}`;
  button.dataset[field] = task.id;
  button.setAttribute('aria-expanded', String(choices[field]));
  button.addEventListener('click', () => {
    choices[field] = !choices[field];
    if (field === 'commands' && !choices.commands) taskKeyDetails.delete(task.id);
    render(store, true);
  });
  card.append(button);
};
// Commands whose outcome the page recorded as unknown by itself, and later runs of the same bytes.
const unknownByPage = outcome => outcome?.content?.outcome === 'unknown' && outcome.content.automatic === true;
const ranAgain = (task, index) => task.completed.slice(index + 1).some(([id, later]) => !id.startsWith('$') && later.name === 'exec' &&
  later.arguments.machine === task.completed[index][1].arguments.machine && later.arguments.command === task.completed[index][1].arguments.command);

const readTaskKeyDetails = (task, commands, keys, store) => {
  if (!sessionHistoryAvailable(store) || taskKeyDetails.has(task.id) ||
      !commands.some(([, tool, outcome]) => tool.name === 'request_ai_key' &&
        typeof outcome?.content?.path === 'string' &&
        !keys.some(key => key?.path === outcome.content.path))) return;
  const request = crypto.randomUUID();
  taskKeyDetails.set(task.id, {request, machine: task.machine, revision: task.revision});
  snapshotWorker().postMessage({task_details: {id: task.id, history: 'key-metadata', request}});
};
// A command row stays on one line: the command is cut at the edge, its result never is.
const oneLine = row => {
  const [text, result] = row.textContent.split('\n');
  if (!result) return;
  row.className = 'command-row';
  row.replaceChildren(...[`${text} `, result].map(part => {
    const span = document.createElement('span'); span.textContent = part;
    return span;
  }));
};
const renderTaskCommands = (card, task, store) => {
  const currentKeys = (store.poc_targets ?? []).find(target => target.machine === task.machine)?.application_inference_keys;
  const keys = Array.isArray(currentKeys) ? currentKeys : [];
  const commands = task.completed.filter(([id]) => !id.startsWith('$report:'));
  readTaskKeyDetails(task, commands, keys, store);
  const historicalKeys = taskKeyDetails.get(task.id)?.keys ?? [];
  const unknown = new Set();
  for (const [id, tool, outcome] of commands) {
    const repeat = tool.name === 'exec' && !id.startsWith('$') && unknown.has(`${tool.arguments.machine}\n${tool.arguments.command}`);
    if (unknownByPage(outcome)) unknown.add(`${tool.arguments.machine}\n${tool.arguments.command}`);
    if (id.startsWith('$verify-batch') && typeof outcome?.content?.refused === 'string') {
      paragraph(card, `The machine setup check could not start: ${outcome.content.refused}`);
      rawDetails(card, {outcome}, ['task', task.id, 'completed', id]);
      continue;
    }
    if (id.startsWith('$verify:') || id.startsWith('$verify-batch') || tool.name === 'offer_file' && outcome.content?.status === 'offered') continue;
    if (tool.name === 'ask_operator') {
      const answered = typeof outcome.answer === 'string';
      paragraph(card, answered ? `Answered: ${outcome.answer}.` : outcome.content?.refused ?? 'The question could not be asked.');
      rawDetails(card, {tool: answered ? tool : {name: tool.name}, outcome}, ['task', task.id, 'completed', id]);
      continue;
    }
    if (tool.name === 'request_ai_key') {
      const created = outcome?.content?.status === 'created';
      const declined = outcome?.content?.status === 'declined';
      const application = shortLine(tool.arguments.application, 64);
      paragraph(card, outcome?.content?.outcome === 'unknown' ? `The AI key placement for ${application} has an unknown outcome.` : created ? `Created an AI key for ${application} on this machine (${aiKeyTerms(outcome.content.limit_usd, outcome.content.reset_period, outcome.content.expires)})` : declined ? `Didn't create an AI key for ${application}.` : `Couldn't create an AI key: ${shortLine(outcome?.content?.reason ?? 'the outcome is unavailable', 160)}.`);
    } else oneLine(paragraph(card, id.startsWith('$before:') ? 'Read the listening ports before setup.' : outcome?.content?.step ? `${outcome.content.step} (${commandResultWord(outcome)})` : id.startsWith('$fixed:') ? (tool.name === 'done' ? 'Every setup step is done; the final checks follow.' : 'Farseed showed what the standard setup needs.') : tool.name === 'exec' ? `${repeat ? 'Ran again after an unknown outcome' : 'Ran'}: ${(!id.startsWith('$rerun:') && playbookCommand(controlCenterOrigin(task, id))) || commandSummary(tool.arguments.command)}\n(${commandResultWord(outcome)})` : tool.name === 'propose_declaration' ? 'The AI proposed requirements.' : tool.name === 'done' ? 'The AI handed the work over for checks.' : 'Completed a step.'));
    const path = outcome?.content?.path;
    const machineKey = tool.name === 'request_ai_key' && typeof path === 'string'
      ? keys.find(key => key?.path === path) ?? historicalKeys.find(key => key?.path === path)
      : undefined;
    const identity = ['task', task.id, 'completed', id];
    const ran = tool.name === 'exec' && outcome?.content;
    if (ran && ['stdout', 'stderr'].some(field => typeof ran[field] === 'string' && ran[field])) {
      const fold = detailFold(card, 'Output', [...identity, 'output']);
      fold.dataset.commandOutputView = '';
      exitPill(fold.querySelector('summary'), ran);
      for (const field of ['stdout', 'stderr']) {
        if (typeof ran[field] === 'string' && ran[field]) outputStream(fold, field, ran[field], ran[`${field}_truncated`] === true);
      }
    }
    const details = rawDetails(card, {tool: tool.name === 'done' ? {name: tool.name, arguments: {machine: tool.arguments.machine}} : tool, outcome, ...(machineKey ? {application_inference_key: machineKey} : {})}, identity);
    if (tool.name === 'request_ai_key') details.dataset.foldKey = JSON.stringify(identity);
  }
};

const renderPendingAssumption = (card, task, worker) => {
  const offer = task.disposition_offer;
  const reissued = task.proposal?.call_id.startsWith('$rerun:');
  const unsent = reissued && task.rerun_unsent === true;
  if (unsent) {
    paragraph(card, 'Farseed has not sent this command yet. Resume sends it to the machine once.');
    paragraph(card, "If Farseed can't send it, choose Let the AI decide: this command still needs to run, and the AI will be told so.");
  } else if (reissued) {
    paragraph(card, 'Farseed sent this command once more and the machine has no record of it either. Farseed will not send it again by itself.');
    paragraph(card, 'It already ran clears the obligation and sends nothing. Let the AI decide keeps the obligation: this command still needs to run.');
  }
  const placement = task.proposal?.tool.name === 'request_ai_key';
  const labels = placement
    ? {as_if_not_done: 'Assume the key was not saved', as_if_done: 'Assume the key was saved'}
    : unsent
    ? {as_if_not_done: 'Let the AI decide'}
    : reissued
    ? {as_if_done: 'It already ran', as_if_not_done: 'Let the AI decide'}
    : {as_if_not_done: "Carry on as if it didn't run", as_if_done: 'Carry on as if it ran'};
  const confirmation = document.createElement('section');
  confirmation.dataset.pendingConfirmation = task.id;
  const showConfirmation = () => {
    confirmation.replaceChildren();
    const draft = taskDispositionDrafts.get(task.id);
    if (!draft) return;
    const snapshot = draft.confirmation;
    const subject = placement ? 'AI key placement' : 'earlier command';
    paragraph(confirmation, `The ${subject} on ${snapshot.machine} still has no confirmed result.`);
    rawDetails(confirmation, snapshot, ['task', task.id, 'confirmation']);
    paragraph(confirmation, `The result stays unknown. Your choice: ${labels[draft.continuation]}.`);
    paragraph(confirmation, placement
      ? 'The recorded key will never be sent again.'
      : reissued
      ? draft.continuation === 'as_if_done'
        ? 'The AI will be told you recorded this command as already run and must not run it again to meet this obligation.'
        : 'This command still needs to run. The AI will be told that; Farseed will not send it again by itself.'
      : 'The AI may then run the same command again.');
    paragraph(confirmation, 'If the earlier command arrives or runs late, it can overlap later commands and the page will never show it.');
    if (snapshot.read === 'incomplete') paragraph(confirmation, 'The incomplete command may still be running.');
    if (snapshot.remaining.length) paragraph(confirmation, 'Other commands still have unknown results. This choice does not clear them; the machine stays paused for them.');
    if (snapshot.standing) {
      paragraph(confirmation, 'This replaces your earlier choice for this command. Other commands covered by that choice keep their unknown results.');
    }
    const confirm = document.createElement('button'); confirm.type = 'button'; confirm.textContent = 'Confirm unknown outcome';
    confirm.addEventListener('click', () => {
      confirm.disabled = true;
      taskDispositionDrafts.delete(task.id);
      worker.postMessage({task: {action: 'dispose-pending', id: task.id, session: task.start_session, ...draft}});
    });
    const cancel = document.createElement('button'); cancel.type = 'button'; cancel.textContent = 'Cancel assumption';
    cancel.addEventListener('click', () => { taskDispositionDrafts.delete(task.id); showConfirmation(); });
    confirmation.append(confirm, cancel);
  };
  for (const [continuation, label] of Object.entries(labels)) {
    const choose = document.createElement('button'); choose.type = 'button'; choose.textContent = label;
    choose.dataset.pendingAssumption = continuation;
    choose.addEventListener('click', () => {
      taskDispositionDrafts.set(task.id, {confirmation: structuredClone(offer), continuation});
      showConfirmation();
    });
    card.append(choose);
  }
  card.append(confirmation); showConfirmation();
};

const renderPlacementDisposition = (card, task, id, outcome) => {
  const assumption = outcome.continuation === 'as_if_done' ? 'was saved' : 'was not saved';
  paragraph(card, `The AI key placement’s result is unknown. You recorded the assumption that the key ${assumption} on the machine.`);
  if (outcome.machine_held) paragraph(card, 'Other commands still have unknown results. The machine stays paused for them.');
  paragraph(card, 'The earlier write may still arrive or run late. The recorded key will never be sent again.');
  rawDetails(card, outcome, ['task', task.id, 'unknown', id]);
};

// What a stopped task offers beside its reason: another try or the AI for a fixed step, credit when
// the credit ran out, and a new key when the key's own limit was met. Undefined: only Resume.
const creditUsedUp = 'Inference credit used up.';
const keyLimitReached = 'This session\u2019s AI key reached its 1 USD limit.';
// How a stopped standard setup goes on by one press: its own steps run again from the one that stopped.
const goOnFixed = (task, session, worker) => worker.postMessage({task: {id: task.id, session: session.identity,
  ...(cutStep(task) ? {action: 'dispose-pending', confirmation: structuredClone(task.disposition_offer), continuation: 'as_if_not_done'}
    : task.standard_setup?.help == null ? {action: 'resume'} : {action: 'fixed-steps', revision: task.revision})}});
const taskFix = (task, session, store, worker) => {
  const cut = cutStep(task);
  if (task.status !== 'paused' || (task.pending && !cut) || awaitingAiKey(task) || awaitingOperator(task)) return;
  const setup = task.standard_setup;
  const reason = (task.pause_reason ?? '').replaceAll("'", '\u2019');
  const section = document.createElement('section');
  section.dataset.taskFix = '';
  const add = (text, press, main = false) => {
    const button = document.createElement('button');
    button.type = 'button'; button.textContent = text;
    if (main) button.dataset.mainTask = '';
    button.addEventListener('click', () => { button.disabled = true; press(); });
    section.append(button);
  };
  const send = request => worker.postMessage({task: {id: task.id, session: session.identity, ...request}});
  const helping = Boolean(setup && setup.help !== null);
  const failed = Boolean(setup?.failed) && !helping;
  const findings = Boolean(setup) && task.verifying && task.pause_reason === 'Handed over with findings';
  const title = text => { const node = document.createElement('strong'); node.textContent = text; section.append(node); section.setAttribute('role', 'group'); section.setAttribute('aria-label', text); };
  // The setup itself needs no AI: its own steps come first, and the AI is only another way to go on.
  const aside = helping || workspace.unfinished(task);
  const back = () => { if (helping) add('Go back to the fixed steps', () => goOnFixed(task, session, worker), aside); };
  if (cut) {
    title(`${setup.step} was cut off`);
    paragraph(section, 'The server has no result for this step, as after a restart. Trying again is safe: it does only what is not done yet, and what was finished before stays.');
    add('Try again', () => goOnFixed(task, session, worker), true);
  } else if (session.credit_backed && reason.includes(creditUsedUp)) {
    title(aside ? 'Or go on with the AI' : 'Your AI credit is used up');
    paragraph(section, aside ? 'The AI\u2019s credit for this work is used up. The setup does not need it; add credit only if you want the AI to go on.'
      : 'Add credit and this task goes on from here. Nothing on the server is lost.');
    back();
    add('Add AI credit', () => workspace.addCredit(task.machine, () => send({action: 'resume'}), true), !aside);
    add('Resume', () => send({action: 'resume'}));
  } else if (session.credit_backed && reason.includes(keyLimitReached)) {
    title(aside ? 'Or go on with the AI' : 'This session\u2019s AI key reached its limit');
    paragraph(section, `${aside ? 'This session\u2019s AI key reached its 1 USD limit. The setup does not need the AI. ' : ''}Each key can spend at most 1 USD of your credit. A new key has the same limit.`);
    back();
    add('New key', () => worker.postMessage({credit_request: {action: 'new_key', session: session.identity, resume: {id: task.id, session: session.identity}}}), !aside);
  } else if (failed || findings) {
    title(failed ? `${setup.step} did not work` : 'The final checks found a difference');
    const key = givesHermesKey(task);
    // The step failed again after another try: help is named first, and trying stays free.
    const stuck = failed && setup.tries > 1;
    if (!key) paragraph(section, failed
      ? `Sorry, the setup could not finish by itself. ${stuck ? `This step ran ${setup.tries} times. ` : ''}${setup.done} of ${setup.total} steps are done and stay done.`
      : 'Sorry, the setup is not finished yet. All its steps ran, but the last checks did not find everything as it should be.');
    if (failed && setup.detail) paragraph(section, `The server said: ${shortLine(setup.detail, 240)}`);
    paragraph(section, key ? `Trying again repeats only what is not done yet. ${setup.step.endsWith('use its AI key') ? 'It uses the key that was already made. That key stays active, up to its limit, also when you end this session.' : ''}`
      : stuck ? 'You can try again as often as you like. It is free and repeats only what is not done yet.'
        : `${failed ? 'Try again' : 'Check again'} first. It is free and repeats only what is not done yet.${failed ? ' That can be enough after a slow download or a network fault.' : ''}`);
    // This session cannot use an AI, so no key and no credit is offered in it.
    const noHelp = session.no_ai || key;
    add(failed ? 'Try again' : 'Check again', () => send({action: 'resume'}), !stuck || noHelp);
    if (noHelp) {
      if (!key) paragraph(section, 'If that is not enough, an AI can look for the cause. This setup was started without an AI connection, so it needs a new session: end this one, turn on \u201cUse my own AI\u201d, then press \u201cFinish with the standard setup\u201d on this server\u2019s page. What is done stays.');
      add('End this session', () => worker.postMessage({task: {action: 'end-session', session: session.identity}}));
    } else {
      const keySet = store.poc_configuration?.key_set, credit = store.credit?.can_start;
      const ownKey = !session.credit_backed || (keySet && !store.credit?.selected);
      const help = () => send({action: 'fixed-help', revision: task.revision});
      paragraph(section, `${stuck ? 'To finish this setup, an AI can look for the cause.' : 'If that is not enough, an AI can look for the cause.'} It sees ${failed ? 'this step\u2019s name and output, and what its own commands return, and is told to repair only this step' : 'what the checks found, and what its own commands return, and is told to repair only that'}, with at most 15 replies. It runs commands on this server without asking before each one; every command is listed here. Then Farseed\u2019s own steps go on. ${ownKey ? `It uses your own AI key.${keySet ? '' : ' Farseed asks you to enter the key again.'}` : credit || keySet ? 'It uses your AI credit.' : 'It needs a small amount of prepaid credit or your own AI key. You choose on the next screen, and you pay only an invoice you ask for.'}`);
      add('Use AI to diagnose & finish setup', () => {
        if (session.credit_backed && !credit && !keySet) workspace.addCredit(task.machine, help, true);
        else help();
      }, stuck);
    }
    if (!key && workspace.canRollBack(task, session)) {
      paragraph(section, 'Or go back to the restore point saved before the setup. The rollback card says what it puts back and what it leaves. That is free too.');
      add('Roll back to the restore point', () => { workspace.showRollback(); section.querySelectorAll('button').forEach(button => { button.disabled = false; }); });
    }
  } else if (helping) {
    title('The AI stopped before this step was repaired');
    paragraph(section, 'Sorry, this step still does not work. What was finished stays. Farseed\u2019s own step can run again for free, or the AI can go on.');
    back();
    add('Resume', () => send({action: 'resume'}));
  } else return;
  return section;
};

const renderTasks = (store) => {
  if (store.state !== 'unlocked') taskProgressCounts.clear();
  if (store.state === 'unlocked' && store.lifecycle_state !== 'reconciling' && Array.isArray(store.tasks)) {
    const ids = new Set([...store.tasks.map(task => task.id), ...taskDetails.keys()]);
    for (const cache of [taskCardChoices, taskProgressCounts, taskKeyDetails]) for (const id of cache.keys()) if (!ids.has(id)) cache.delete(id);
  }
  if (store.state !== 'unlocked' || store.lifecycle_state === 'ended') renewalDrafts.clear();
  if (store.state !== 'unlocked' || ['suspended', 'reconciling', 'ended'].includes(store.lifecycle_state)) fileDownloads.clear();
  const worker = snapshotWorker();
  let slot = $('tasks');
  if (!slot) {
    slot = document.createElement('section');
    slot.id = 'tau-tasks';
    $('task-progress').append(slot);
  }
  if (store.state === 'unlocked') {
    for (const card of slot.querySelectorAll('[data-task]')) {
      const requests = card.querySelector('[aria-label="Task request limit"]');
      const steps = card.querySelector('[aria-label="Task step limit"]');
      if (requests && steps) taskLimitDrafts.set(card.dataset.task, [requests.value, steps.value]);
    }
    if (Array.isArray(store.tasks)) {
      const active = new Set(store.tasks.filter(task => !['complete', 'abandoned'].includes(task.status)).map(task => task.id));
      for (const identity of taskLimitDrafts.keys()) if (!active.has(identity)) taskLimitDrafts.delete(identity);
    }
  }
  slot.replaceChildren();
  slot.hidden = store.state !== 'unlocked' || store.seed_backup_stage !== 'inactive';
  if (slot.hidden) return;
  for (const [machine, {identity, id}] of renewalDrafts) {
    const session = (store.sessions ?? []).find(session => session.identity === identity && session.session_state !== 'ended' && session.bound_set.length === 1 && session.bound_set[0] === machine);
    const existing = (store.tasks ?? []).some(task => task.ai_key_renewal && task.start_session === identity && task.machine === machine && !['complete', 'abandoned'].includes(task.status));
    if (!session || existing) { renewalDrafts.delete(machine); continue; }
    const card = document.createElement('section');
    paragraph(card, `Renewing Hermes's AI key on ${machine}: waiting for you.`);
    const target = (store.poc_targets ?? []).find(target => target.machine === machine);
    const draft = {machine, ai_key_limit_usd: target?.ai_key_limit_usd, ai_key_reset_period: target?.ai_key_reset_period, proposal: {tool: {arguments: {application: 'Hermes Agent'}}}};
    renderAiKeyApproval(card, draft, session, store, worker, (decision, answer) => {
      renewalDrafts.delete(machine);
      if (decision === 'create') worker.postMessage({task: {action: 'renew-ai-key', id, machine, session: identity, ...(answer ? {machine_class_answer: answer} : {})}});
      renderTasks(store);
    });
    slot.append(card);
  }
  for (const entry of visibleTasks(store, slot)) {
    const opened = entry.summary ? taskDetails.get(entry.id) : undefined;
    const task = keptTask(opened) ?? entry;
    const missingRecord = task.status === 'paused' && task.disposition_offer?.read === 'missing' &&
      task.proposal?.tool.name === 'exec' && task.proposal.check == null && task.proposal.report == null &&
      !task.proposal.call_id.startsWith('$');
    const card = document.createElement('section');
    card.dataset.task = task.id;
    card.dataset.workMachine = task.machine;
    if (!task.ai_key_renewal && task.start_session) card.dataset.startSession = task.start_session;
    card.dataset.cycleTimings = JSON.stringify(task.cycle_timings ?? []);
    card.dataset.replyTools = JSON.stringify(task.reply_tools ?? []);
    const open = entry.summary ? document.createElement('button') : null;
    if (open) {
      open.type = 'button'; open.dataset.openTask = entry.id;
      open.textContent = opened ? 'Close task' : 'Open task';
      open.disabled = !taskDetailsAvailable(store) || store.lifecycle_state === 'ended';
      open.addEventListener('click', () => {
        if (taskDetails.has(entry.id)) {
          taskDetails.delete(entry.id);
          taskKeyDetails.delete(entry.id);
        }
        else readTaskDetails(entry.id, entry.revision, entry.creation_rank);
        render(store, true);
      });
    }
    const showDetailsState = () => {
      if (opened?.pending || opened?.task && !keptTask(opened)) paragraph(card, 'Opening task…');
      if (opened?.error) paragraph(card, 'This task could not be shown.');
    };
    if (task.summary) card.dataset.taskSummary = 'true';
    if (task.summary && task.machine === undefined) {
      if (open) card.append(open);
      showDetailsState();
      slot.append(card);
      continue;
    }
    const session = (store.sessions ?? []).find(s => s.identity === task.start_session && s.session_state !== 'ended' && s.bound_set.length === 1 && s.bound_set[0] === task.machine);
    if (task.ai_key_renewal) {
      const keyDisposition = task.completed?.find(([, tool, result]) =>
        tool.name === 'request_ai_key' && result.content?.outcome === 'unknown' && result.content.disposition);
      paragraph(card, `Renewing Hermes's AI key on ${task.machine}: ${taskStatus(task.status, task)}.`);
      if (open) card.append(open);
      if (awaitingAiKey(task)) renderAiKeyApproval(card, task, session, store, worker);
      else if (task.verdict) paragraph(card, task.verdict);
      else if (task.pause_reason) paragraph(card, task.pause_reason);
      else if (task.pending) paragraph(card, 'Waiting for the recorded renewal step. Resume collects its result without running it twice.');
      else if (task.status !== 'abandoned') paragraph(card, 'Continuing the AI key renewal.');
      if (task.ai_key_retirement_message && task.ai_key_retirement_message !== task.pause_reason) paragraph(card, task.ai_key_retirement_message);
      if (keyDisposition) renderPlacementDisposition(card, task, keyDisposition[0], keyDisposition[2].content);
      if (session && !['suspended', 'reconciling', 'ended'].includes(store.lifecycle_state) && task.disposition_offer) {
        renderPendingAssumption(card, task, worker);
      }
      if (!['complete', 'abandoned'].includes(task.status) && !awaitingAiKey(task)) {
        for (const [action, label] of [['resume', 'Resume'], ['abandon', 'Stop task']]) {
          if (keyDisposition && action === 'resume') continue;
          const button = document.createElement('button');
          button.type = 'button'; button.textContent = label;
          button.disabled = !session || ['suspended', 'reconciling', 'ended'].includes(store.lifecycle_state);
          button.addEventListener('click', () => {
            button.disabled = true;
            worker.postMessage({task: {action, id: task.id, session: task.start_session}});
          });
          card.append(button);
        }
      }
      showDetailsState();
      slot.append(card);
      continue;
    }
    const heading = paragraph(card, '');
    // Reserve the longest routine status without changing the paragraph the lanes read.
    heading.dataset.taskHeading = `Setting up ${task.machine}: waiting for the machine.`;
    const headingText = document.createElement('span');
    const keyWait = awaitingInferenceKey(task, session, store);
    headingText.textContent = `Setting up ${task.machine}: ${taskState(task, session, store)}.`;
    heading.append(headingText);
    if (open) card.append(open);
    if (task.summary) {
      paragraph(card, shortLine(task.goal, 120));
      if (task.verdict) paragraph(card, task.verdict);
      if (!session && !['complete', 'abandoned'].includes(task.status)) paragraph(card, taskSessionEnded);
      showDetailsState();
      slot.append(card);
      continue;
    }
    if (task.goal.length <= 120) paragraph(card, task.goal);
    else {
      const firstSentence = task.goal.match(/^.*?[.!?](?=\s|$)/s)?.[0] ?? task.goal;
      paragraph(card, shortLine(firstSentence, 120));
      rawDetails(card, {goal: task.goal}, ['task', task.id, 'goal']);
    }
    const choices = taskCardChoices.get(task.id) ?? {commands: false, closeHelp: false};
    taskCardChoices.set(task.id, choices);
    const progress = taskProgress(task);
    card.dataset.completedCommands = String(progress.commands);
    const statusArea = document.createElement('div'); statusArea.dataset.taskStatus = '';
    const origin = taskProgressOrigin(task, progress);
    const setup = task.standard_setup;
    if (setup) paragraph(statusArea, `${setup.done} of ${setup.total} setup steps done${setup.step ? ` · now ${setup.step}` : ''}`);
    else paragraph(statusArea, `${origin?.step && controlCenterLabels.steps[origin.step] ? `Step ${origin.step} of 12 · ${controlCenterLabels.steps[origin.step]} · ` : origin?.step === 0 && origin.block === 'R2' ? 'Fixing a problem · ' : ''}${progress.ran} command${progress.ran === 1 ? '' : 's'} run`);
    const statusLine = paragraph(statusArea, awaitsDecision(task, session) ? 'Waiting for your decision.' : task.status === 'paused' ? 'Task paused.' : ['complete', 'abandoned'].includes(task.status) ? taskStatus(task.status, task) : taskState(task, session, store) === 'waiting for you' ? 'Waiting for you.' : task.verifying ? 'Checking the machine setup.' : 'Working on your setup.');
    card.append(statusArea);
    for (const tool of unsupportedTools(task)) paragraph(card, unsupportedText(tool)).dataset.unsupportedTool = tool.id;
    if (keyWait) {
      statusLine.textContent = 'Waiting for you. Enter the AI key again to continue.';
      const restore = document.createElement('button');
      restore.type = 'button'; restore.textContent = 'Restore inference access'; restore.dataset.restoreInference = task.machine;
      restore.addEventListener('click', () => workspace.restoreInference(task.machine));
      statusArea.append(restore);
    }
    if (task.inference_retry) {
      statusLine.textContent = 'Waiting before trying the AI connection again.';
      rawDetails(card, {retry: task.inference_retry}, ['task', task.id, 'retry']);
    }
    if (!withoutAi(task)) paragraph(card, `${task.requests} of ${task.limits.requests} AI replies used; ${task.steps} of ${task.limits.steps} steps used.`);
    const completedSteps = detailFold(card, 'Completed steps', ['task', task.id, 'completed-steps']);
    const stepLines = new Map();
    for (const [step, result] of [...progress.steps].sort(([a], [b]) => a - b)) {
      const word = commandResultWord(task.completed[result.index][2]);
      stepLines.set(step, paragraph(completedSteps, `Step ${step}: ${controlCenterLabels.steps[step]}, ${result.done ? 'done' : word.startsWith('failed with code ') ? word : 'check not yet recorded'}. `));
    }
    if (!progress.steps.size) paragraph(completedSteps, `${progress.ran} command${progress.ran === 1 ? '' : 's'} run.`);
    for (const {index, step} of progress.keys) {
      const [, tool, outcome] = task.completed[index];
      taskKeyNote(stepLines.get(step) ?? completedSteps, tool, outcome);
      // Lane readers count outcomes in request order, including when steps are revisited.
      const marker = document.createElement('span'); marker.hidden = true;
      marker.dataset[outcome?.content?.status === 'created' ? 'aiKeyCreated' : outcome?.content?.status === 'declined' ? 'aiKeyDeclined' : 'aiKeyFailed'] = '';
      card.append(marker);
    }
    taskCardButton(card, task, choices, 'commands', 'commands', store);
    if (choices.commands) renderTaskCommands(card, task, store);
    else for (const index of progress.answers) {
      // The lanes number live questions from these direct paragraphs, even while folded.
      paragraph(card, `Answered: ${task.completed[index][2].answer}.`).hidden = true;
    }
    if (progress.failed) {
      const [id, tool, outcome] = task.completed[progress.lastFailure];
      paragraph(card, progress.continued ? `${progress.failed} command${progress.failed === 1 ? '' : 's'} failed; the ${withoutAi(task) ? 'setup' : 'AI'} went on.` : `Failed: ${playbookCommand(controlCenterOrigin(task, id)) || commandSummary(tool.arguments.command)} (${commandResultWord(outcome)}).`);
    }
    if (progress.refusedCheck !== undefined && !choices.commands) {
      const outcome = task.completed[progress.refusedCheck][2];
      paragraph(card, `The machine setup check could not start: ${outcome.content.refused}`);
    }
    for (const file of task.file_offers ?? []) {
      const row = document.createElement('div'); row.dataset.fileOffer = file.id;
      const button = document.createElement('button'); button.type = 'button'; button.dataset.fileDownload = file.id;
      button.addEventListener('click', () => {
        const key = fileKey(task.id, file.id);
        if (!fileActionsEnabled() || fileDownloads.get(key)?.pending) return;
        const request = crypto.randomUUID();
        fileDownloads.set(key, {pending: true, request, file});
        updateFileRow(row, task.id, file);
        worker.postMessage({file_download: {id: task.id, offer: file.id, request}});
      });
      row.append(button); paragraph(row, file.why);
      rawDetails(row, {path: file.path, machine: file.machine}, ['task', task.id, 'file', file.id]);
      updateFileRow(row, task.id, file);
      if (['suspended', 'reconciling', 'ended'].includes(store.lifecycle_state)) button.disabled = true;
      card.append(row);
    }
    if (task.proposal && task.proposal.report == null) {
      if (awaitingOperator(task)) {
        const question = task.operator_question;
        const url = question?.link == null ? undefined : operatorLink(question.link);
        if (question && (question.link == null || url && url.href === question.href && url.hostname.toLowerCase() === question.domain)) {
          const row = document.createElement('section'); row.dataset.operatorQuestion = '';
          paragraph(row, question.purpose);
          if (url) {
            const anchor = document.createElement('a'); anchor.dataset.operatorLink = '';
            anchor.href = url.href; anchor.target = '_blank'; anchor.rel = 'noopener noreferrer';
            const domain = document.createElement('strong'); domain.textContent = url.hostname.toLowerCase();
            anchor.append(domain); row.append(anchor);
            const fullLink = document.createElement('code'); fullLink.textContent = url.href;
            row.append(document.createElement('br'), fullLink);
            const userCode = url.searchParams.get('user_code');
            if (userCode && /^[A-Za-z0-9-]{1,32}$/.test(userCode)) {
              const codeLine = paragraph(row, 'Code to check there: ');
              const code = document.createElement('code'); code.textContent = userCode; codeLine.append(code);
              const steps = document.createElement('ol');
              for (const text of [
                'Tap the link. Sign in there, or create an account.',
                'If the page shows a code, check that it is this one. Approve only what you opened from here.',
                question.choices?.length ? `Come back here and press ${question.choices[0]}.` : 'Come back here and choose your answer.',
              ]) {
                const step = document.createElement('li'); step.textContent = text; steps.append(step);
              }
              row.append(steps);
            }
          }
          const unavailable = !session || ['suspended', 'reconciling', 'ended'].includes(store.lifecycle_state);
          let answered = false;
          for (const choice of question.choices ?? ['Done', "Can't"]) {
            const button = document.createElement('button');
            button.type = 'button'; button.textContent = choice;
            button.dataset.operatorChoice = ''; button.dataset.choice = choice; button.disabled = unavailable;
            button.addEventListener('click', () => {
              if (answered || button.disabled) return;
              answered = true;
              for (const control of row.querySelectorAll('button')) control.disabled = true;
              worker.postMessage({task: {action: 'operator-answer', id: task.id, session: session.identity, call_id: task.proposal.call_id, revision: task.revision, answer: choice}});
            });
            row.append(button);
          }
          card.append(row);
        }
      } else if (awaitingAiKey(task)) {
        renderAiKeyApproval(card, task, session, store, worker);
      } else if (task.proposal.call_id.startsWith('$rerun:')) {
        const label = task.pending ? task.status === 'paused' ? 'Re-issued command' : 'Running again' : 'Ready to send once more';
        statusLine.textContent = `${label}: ${commandSummary(task.proposal.tool.arguments.command)}`;
        paragraph(card, statusLine.textContent).hidden = true;
      } else if (!missingRecord) statusLine.textContent = (task.proposal.call_id.startsWith('$before:') ? 'Next: read the listening ports before setup.' : task.proposal.call_id.startsWith('$verify:') || task.proposal.call_id.startsWith('$verify-batch') ? 'Next: check the machine setup.' : setup && task.proposal.call_id.startsWith('$fixed:') ? (task.proposal.tool.name === 'propose_declaration' ? 'Next: your approval of what the standard setup needs.' : setup.step ? `Now: ${setup.step}` : 'Next: the final checks.') : task.proposal.tool.name === 'exec' ? `Next: ${playbookCommand(controlCenterOrigin(task, task.proposal.call_id)) || commandSummary(task.proposal.tool.arguments.command)}` : task.proposal.tool.name === 'propose_declaration' ? 'Next: a requirements proposal from the AI.' : task.proposal.tool.name === 'done' ? 'Next: the handover from the AI.' : task.proposal.tool.name === 'request_ai_key' ? `Creating an AI key for ${shortLine(task.proposal.tool.arguments.application, 64)} and saving it on the machine.` : 'Next: a step.');
      rawDetails(card, task.proposal.tool, ['task', task.id, 'proposal', task.proposal.call_id]);
    }
    if (task.pending && task.proposal?.report == null) {
      if (!missingRecord && !cutStep(task) && !(task.proposal?.call_id.startsWith('$rerun:') && task.disposition_offer)) {
        if (task.proposal?.call_id.startsWith('$rerun:')) statusLine.textContent += ' Waiting for the re-issued command. Resume checks its result without running it twice.';
        // A step of the standard setup is collected by itself, however long it takes.
        else if (!(fixedSteps(task) && routineTask(task))) statusLine.textContent = 'Waiting for the earlier command. Resume checks its result without running it twice.';
      }
      rawDetails(card, task.pending, ['task', task.id, 'pending']);
    }
    if (task.pause_reason) {
      if (routineTask(task)) statusLine.textContent = plainPause(task.pause_reason);
      else if (!cutStep(task)) paragraph(card, plainPause(task.pause_reason));
      rawDetails(card, {reason: task.pause_reason}, ['task', task.id, 'pause']);
    }
    for (const check of task.verification) {
      const line = paragraph(card, checkSummary(check, task.completed[progress.jobs.get(check.job)]?.[2]));
      line.dataset.harnessRead = check.command;
      rawDetails(card, check, ['task', task.id, 'check', check.command, check.job]);
    }
    if (task.verdict) {
      paragraph(card, task.verdict);
      if (checkedText(task.verdict)) paragraph(card, checkedText(task.verdict));
      renderDeliveredUrls(card, taskDeliveredUrls(task));
    }
    for (const finding of task.findings ?? []) {
      const service = finding.service?.name;
      paragraph(card, ['sign_in', 'control_center', 'control_center_files', 'unmet_command'].includes(finding.field) ? finding.detail : service ? `${service} does not match the approved setup.` : finding.field === 'inbound' ? 'The listening ports do not match the approved setup.' : `A setup check found a difference or could not finish. ${shortLine(finding.detail, 160) || 'No further reason is available.'}`);
      rawDetails(card, finding);
    }
    for (const note of task.notes ?? []) paragraph(card, note.text === 'enabled, restart not demonstrated'
      ? `${note.service.name} is set to start at boot (a reboot was not tested).`
      : note.text === 'stopped since a restart, as approved' ? `${note.service.name} stopped after a restart, as approved.` : `${note.service.name}: ${note.text}`);
    let reports;
    if (task.reports?.length) {
      reports = document.createElement('section');
      paragraph(reports, 'Checks the AI wrote — not part of Delivered');
      if (task.pending && task.proposal?.report != null) {
        paragraph(reports, 'Waiting for the earlier check. Resume checks its result without running it twice.');
        rawDetails(reports, task.pending, ['task', task.id, 'pending-report']);
      }
      for (const report of task.reports) showCheckReport(reports, report);
      card.append(reports);
    }
    for (const index of progress.unknown) {
      const [id, tool, result] = task.completed[index];
      if (result.content?.outcome === 'unknown' && result.content?.disposition) {
        const outcome = result.content;
        const parent = id.startsWith('$report:') && reports ? reports : card;
        if (tool.name === 'request_ai_key') {
          renderPlacementDisposition(parent, task, id, outcome);
          continue;
        }
        if (unknownByPage(result)) {
          const summary = commandSummary(task.completed[index][1].arguments.command);
          paragraph(parent, ranAgain(task, index) ? `The machine no longer had the result of ${summary}. The AI checked and ran it again.`
            : task.status === 'complete' ? `One command’s outcome was unknown: ${summary}. The AI checked the machine and went on without running it again.`
            : `The machine no longer has the result of ${summary}. Farseed didn’t run it again; the AI was told to check the machine first.`);
          rawDetails(parent, outcome, ['task', task.id, 'unknown', id]);
          continue;
        }
        paragraph(parent, `The earlier command’s result is unknown. You chose to carry on as if it ${outcome.continuation === 'as_if_done' ? 'ran' : 'did not run'}.`);
        if (outcome.machine_held) paragraph(parent, 'Other commands still have unknown results. The machine stays paused for them.');
        paragraph(parent, 'The earlier command may arrive or run late and overlap later commands. The page will never show that late result.');
        rawDetails(parent, outcome, ['task', task.id, 'unknown', id]);
      }
    }
    if (task.status === 'complete' && task.verdict && session && store.lifecycle_state !== 'ended') {
      paragraph(card, `Finished? End session ${withoutAi(task) ? 'closes this work' : "stops Farseed's AI and cancels its session key"}. The server keeps running. A rented server runs until its paid period ends; nothing is cancelled with the provider.`);
      for (const {index} of progress.keys) {
        const [, tool, outcome] = task.completed[index];
        if (tool.name === 'request_ai_key' && outcome?.content?.status === 'created') paragraph(card, `The AI key for ${shortLine(tool.arguments.application, 64)} was issued for use with available credit, up to its limit, ${outcome.content.reset_period === 'monthly' ? 'with no expiry, until revoked' : 'until expiry or revocation'}.`);
      }
      const identity = session.identity;
      const end = document.createElement('button');
      end.type = 'button'; end.textContent = 'End session'; end.dataset.endSession = identity;
      end.addEventListener('click', () => { end.disabled = true; worker.postMessage({task: {action: 'end-session', session: identity}}); });
      card.append(end);
    }
    if (['complete', 'abandoned'].includes(task.status)) { slot.append(card); continue; }
    const closeHelp = document.createElement('button');
    closeHelp.type = 'button'; closeHelp.textContent = 'What if I close this page?'; closeHelp.dataset.closeHelp = task.id;
    closeHelp.setAttribute('aria-expanded', String(choices.closeHelp));
    closeHelp.addEventListener('click', () => { choices.closeHelp = !choices.closeHelp; render(store, true); });
    card.append(closeHelp);
    if (choices.closeHelp) {
      paragraph(card, 'Unlock and enter any key the page asks for. Work that can continue picks up then. The task keeps the same session, machine, approvals and limits. If it stays paused, press Resume.');
      paragraph(card, 'To lock the page, go Back to Home and tap Lock. The work picks up again when you unlock.');
    }
    const action = (text, request, parent = card) => {
      const button = document.createElement('button');
      button.type = 'button'; button.textContent = text;
      button.addEventListener('click', () => { button.disabled = true; worker.postMessage({ task: { id: task.id, ...request } }); });
      parent.append(button);
    };
    const live = session && store.lifecycle_state !== 'ended';
    let byHand = false;
    const fix = live ? taskFix(task, session, store, worker) : undefined;
    if (fix) card.append(fix);
    else if (live && awaitsDecision(task, session)) { /* The decision goes on; Resume would only pause again. */ }
    // The fixed steps go on by themselves; a hand on them stays in the details below.
    else if (live && fixedSteps(task) && routineTask(task) && !session.readiness_reason) byHand = true;
    else if (live) {
      action('Resume', { action: 'resume', session: session.identity });
    } else if (workspace.unfinished(entry)) paragraph(card, 'This task\u2019s session has ended. The standard setup can still finish its work.');
    else if (entry.summary || task.session_ended === true && store.lifecycle_state !== 'ended') paragraph(card, taskSessionEnded);
    else if (!session) paragraph(card, 'Unlock to restore this task’s session.');
    if (session && task.verifying && task.status === 'paused' && !task.pending) {
      action('Prepare complete re-check', { action: 'retry-checks', session: session.identity });
    }
    if (session && store.lifecycle_state !== 'ended') {
      for (const command of task.unmet_commands ?? []) {
        if (!(task.acknowledgeable_commands ?? []).includes(command.created)) continue;
        const decision = document.createElement('section');
        paragraph(decision, `Command awaiting confirmation on ${command.machine}: ${commandSummary(command.command)}`);
        paragraph(decision, 'If you know this command already ran, record that here. Nothing is sent by this choice. Its result stays unknown; verification still decides Delivered.');
        const choose = document.createElement('button'); choose.type = 'button'; choose.textContent = 'It already ran';
        choose.dataset.commandObligation = String(command.created);
        choose.addEventListener('click', () => {
          choose.disabled = true;
          worker.postMessage({task: {action: 'command-already-ran', id: task.id, session: session.identity, revision: task.revision, obligation: command.created}});
        });
        decision.append(choose);
        card.append(decision);
      }
    }
    if (session && store.lifecycle_state !== 'ended' && task.disposition_offer && !cutStep(task)) {
      const offer = task.disposition_offer;
      if (missingRecord) {
        taskDispositionDrafts.delete(task.id);
        const decision = document.createElement('section');
        decision.dataset.missingRecord = '';
        paragraph(decision, 'The machine has no record of this command, so it may never have arrived.');
        if (task.rerun_refusal) paragraph(decision, task.rerun_refusal);
        else {
          paragraph(decision, 'Running it again is the usual choice. If it did arrive, running it again repeats its changes. This is your decision.');
          paragraph(decision, 'Run it again: Farseed will send this command to the machine once more.');
        }
        paragraph(decision, 'It already ran: nothing is sent, and the AI carries on.');
        paragraph(decision, 'The earlier result stays unknown. The earlier command may arrive or run late, overlap later commands, and its late result will not appear here.');
        if (offer.remaining.length) paragraph(decision, 'Other commands still have unknown results. This choice does not clear them; the machine stays paused for them.');
        if (offer.standing) paragraph(decision, 'This replaces your earlier choice for this command. Other commands covered by that choice keep their unknown results.');
        let chosen = false;
        for (const [continuation, label] of [['as_if_not_done', 'Run it again'], ['as_if_done', 'It already ran']]) {
          if (continuation === 'as_if_not_done' && task.rerun_refusal) continue;
          const choose = document.createElement('button'); choose.type = 'button'; choose.textContent = label;
          choose.dataset.pendingAssumption = continuation;
          if (continuation === 'as_if_not_done') choose.dataset.pendingRetry = '';
          choose.addEventListener('click', () => {
            if (chosen || choose.disabled) return;
            chosen = true;
            for (const control of decision.querySelectorAll('button')) control.disabled = true;
            worker.postMessage({task: {action: 'dispose-pending', id: task.id, session: task.start_session, confirmation: structuredClone(offer), continuation}});
          });
          decision.append(choose);
        }
        card.append(decision);
      } else {
        renderPendingAssumption(card, task, worker);
      }
    } else if (task.disposition_refusal) {
      paragraph(card, `Saved reason: ${shortLine(task.disposition_refusal, 160)}`);
      paragraph(card, 'The page cannot accept a choice about the unknown result yet. Review the saved reason above before continuing.');
      rawDetails(card, {reason: task.disposition_refusal}, ['task', task.id, 'choice-refused']);
    }
    paragraph(card, 'Stop task ends this task here. What was already done on the machine stays, and the machine keeps running; a rented server runs until its paid period ends.');
    action('Stop task', { action: 'abandon' });
    const requests = document.createElement('input'); requests.type = 'number'; requests.min = task.limits.requests; requests.max = 1000; requests.value = taskLimitDrafts.get(task.id)?.[0] ?? task.limits.requests; requests.setAttribute('aria-label', 'Task request limit');
    const steps = document.createElement('input'); steps.type = 'number'; steps.min = task.limits.steps; steps.max = 2000; steps.value = taskLimitDrafts.get(task.id)?.[1] ?? task.limits.steps; steps.setAttribute('aria-label', 'Task step limit');
    const raise = document.createElement('button'); raise.type = 'button'; raise.textContent = 'Raise limits';
    raise.addEventListener('click', () => { raise.disabled = true; worker.postMessage({ task: { action: 'raise', id: task.id, limits: { requests: Number(requests.value), steps: Number(steps.value) } } }); });
    const requestLabel = document.createElement('label'); requestLabel.textContent = 'AI reply limit'; requestLabel.append(requests);
    requestLabel.hidden = withoutAi(task);
    const stepLabel = document.createElement('label'); stepLabel.textContent = 'Step limit'; stepLabel.append(steps);
    const details = document.createElement('details'); details.dataset.taskDetails = task.id; details.dataset.foldKey = JSON.stringify(['task',task.id,'limits']);
    const summary = document.createElement('summary'); summary.textContent = 'Task details'; details.append(summary, requestLabel, stepLabel, raise); card.append(details);
    if (byHand) action('Resume', { action: 'resume', session: session.identity }, details);
    slot.append(card);
  }
};

const deliveryTaskChecksPassed = task => {
  if (!task || ![
    'Delivered (service and TCP checks only)',
    'Delivered (service, TCP and sign-in checks only)',
    'Delivered (service, TCP, sign-in and control-center checks only)',
    'Handed over with findings',
  ].includes(task.verdict) || !Array.isArray(task.findings ?? []) ||
      !(task.findings ?? []).every(finding => ['control_center_files', 'unmet_command'].includes(finding?.field)) ||
      !Array.isArray(task.read_plan) || !Array.isArray(task.verification) ||
      task.read_plan.length === 0 || task.read_plan.length !== task.verification.length) return false;
  return task.read_plan.every((read, index) => {
    const observation = task.verification[index]?.observation;
    if (!read || !observation) return false;
    switch (read.kind) {
      case 'running':
      case 'enabled':
        return typeof read.service?.name === 'string' && read.service.name.length > 0 &&
          observation.kind === read.kind && observation.value === true;
      case 'listeners':
        return observation.kind === 'sockets' && Array.isArray(observation.value);
      case 'sign_in':
        return typeof read.url === 'string' && read.url.length > 0 && observation.kind === 'sign_in';
      case 'control_center':
        return observation.kind === 'control_center' && observation.value?.passed === true;
      default:
        return false;
    }
  });
};
const deliveryCheckExcerptLines = verification => typeof verification?.excerpt === 'string' ? verification.excerpt.split(/\r?\n/) : [];

const renderDeliveryTaskUrls = (card, machine, store, entry) => {
  const verdictTasks = (store.tasks ?? []).filter(task => !task.ai_key_renewal && task.machine === machine && task.verdict);
  if (verdictTasks.length === 1 && entry.task_urls_eligible === true) renderDeliveredUrls(card, taskDeliveredUrls(verdictTasks[0]));
};

const renderDelivery = (section, machine, store) => {
  const worker = snapshotWorker();
  const entry = (store.delivery ?? []).find(d => d.machine === machine);
  if (!entry) return;
  const delivery = keptDelivery(machine) ?? entry;
  // A machine whose purchase is still open has nothing to report about delivery yet: its target is saved only once it
  // is paid for and running.
  if (store.procurement?.machine === machine && !(store.poc_targets ?? []).some(target => target.machine === machine) &&
      delivery.verdict === 'delivery evidence not yet supplied' && (delivery.findings_count ?? (delivery.findings ?? []).length) === 0) return;
  const isLive = !delivery.summary && (store.poc_targets ?? []).some(target => target.machine === machine);
  const fixtureBreak = isLive ? (delivery.fixture_limit ?? '').indexOf('. ') : -1;
  const card = document.createElement('section');
  card.dataset.deliveryCard = card.dataset.workMachine = machine;
  const heading = document.createElement('h3');
  heading.textContent = `Delivery for ${machine}`;
  card.append(heading);
  const plain = isLive && delivery.last_check == null && delivery.last_completed_check == null &&
    (delivery.findings ?? []).length === 0 && delivery.findings_unknown !== true &&
    (delivery.applications ?? []).length === 0 && (delivery.subsequent_placement_sessions ?? []).length === 0;
  if (plain) {
    const verdict = document.createElement('p');
    verdict.dataset.deliveryVerdict = machine;
    verdict.textContent = "This card lists what Farseed checked on this machine itself, and what it didn't. The fuller check against Farseed's lockdown checklist isn't in this version. Each setup task's own result is on its task card.";
    card.append(verdict);
    if (entry.summary) deliveryDetailsButton(card, machine, 'delivery details', store);
    const recordTasks = (store.tasks ?? []).filter(task => task.machine === machine && task.summary !== true &&
      Array.isArray(task.read_plan) && task.read_plan.length > 0);
    const summaryTasks = (store.tasks ?? []).filter(task => !task.ai_key_renewal && task.machine === machine && task.summary === true);
    const task = recordTasks.length === 1 ? recordTasks[0] : null;
    const checked = document.createElement('section');
    checked.dataset.deliveryChecked = machine;
    if (deliveryTaskChecksPassed(task)) {
      const count = task.read_plan.length;
      const when = withoutAi(task) ? 'After its last step' : 'When the AI handed the setup over';
      paragraph(checked, count === 1
        ? `${when}, Farseed ran 1 check on this machine itself. It passed:`
        : `${when}, Farseed ran ${count} checks on this machine itself. All ${count} passed:`);
      const list = document.createElement('ul');
      for (const [index, read] of task.read_plan.entries()) {
        const item = document.createElement('li');
        switch (read.kind) {
          case 'running': item.textContent = `${read.service.name} is running`; break;
          case 'enabled': item.textContent = `${read.service.name} is set to start at boot`; break;
          case 'listeners': item.textContent = 'Only the TCP ports the setup declared are listening'; break;
          case 'sign_in': item.textContent = `${read.url} asks for a sign-in`; break;
          case 'control_center': {
            const lastLine = deliveryCheckExcerptLines(task.verification[index]).filter(line => line.trim()).at(-1) ?? '';
            const counts = /^CHECKS done PASS (\d+)\/(\d+)$/.exec(lastLine);
            item.textContent = counts && BigInt(counts[1]) > 0n && BigInt(counts[1]) === BigInt(counts[2])
              ? `The control center's own final check: all ${BigInt(counts[1])} of its checks passed`
              : "The control center's own final check passed";
            break;
          }
        }
        list.append(item);
      }
      checked.append(list);
      if (task.read_plan.some(read => read.kind === 'control_center')) {
        paragraph(checked, "The control center's check records names only for checks that fail, so the ones that passed aren't listed here.");
      }
      if ((task.findings ?? []).length > 0) {
        paragraph(checked, 'The setup still has something left to do outside these checks. Its task card says what.');
      }
    } else if (task) {
      const count = task.read_plan.length;
      const results = Array.isArray(task.verification) ? task.verification.filter(entry => entry?.observation != null).length : 0;
      paragraph(checked, results === 0
        ? `Farseed's own final checks on this machine have no result yet: 0 of ${count}. The task card shows what happens next.`
        : `Farseed's own final checks on this machine haven't all passed: ${results} of ${count} have a result so far. The task card shows which, and what to do next.`);
    } else if (recordTasks.length > 1) {
      paragraph(checked, `Farseed has final-check records from ${recordTasks.length} setup tasks on this machine. Each task card shows its own results.`);
    } else if (summaryTasks.length > 0 || entry.earlier_task_summary === true) {
      paragraph(checked, "This machine's earlier tasks are available in the task list. Each task card shows its result.");
    } else if (store.earlier_task_count === 0) {
      paragraph(checked, "Farseed has no record of its own final checks on this machine yet.");
    } else paragraph(checked, 'Check the task list for earlier setup results.');
    card.append(checked);
    const unchecked = document.createElement('section');
    unchecked.dataset.deliveryUnchecked = machine;
    paragraph(unchecked, "What Farseed didn't check:");
    const list = document.createElement('ul');
    const addUnchecked = text => {
      const item = document.createElement('li');
      item.textContent = text;
      list.append(item);
    };
    addUnchecked("The whole machine against Farseed's lockdown checklist: this version can't run that check yet");
    addUnchecked('Where the machine connects out to');
    if (task) {
      if (task.read_plan.some(read => read?.kind === 'enabled')) addUnchecked('That the services come back after a restart: no reboot was tried');
      if (task.read_plan.some(read => read?.kind === 'sign_in')) addUnchecked('That the apps work the way you want: the sign-in checks only show that each address asks for a sign-in');
      if (task.read_plan.some((read, index) => read?.kind === 'control_center' &&
          deliveryCheckExcerptLines(task.verification?.[index]).includes('T3 Code: not linked yet (the user chose Later)'))) {
        addUnchecked("Your T3 Code link: you chose Later, so it isn't linked yet");
      }
    }
    addUnchecked("Anything that changes later: Farseed doesn't keep watching the machine, so these results are from when the checks ran");
    unchecked.append(list);
    card.append(unchecked);
    renderDeliveryTaskUrls(card, machine, store, entry);
    if (Number.isInteger(delivery.reports_count)) renderCommandHistory(card, delivery, entry, machine, store);
    section.append(card);
    return;
  }
  if (delivery.summary === true && (store.poc_targets ?? []).some(target => target.machine === machine) &&
      delivery.verdict === 'delivery evidence not yet supplied' && delivery.findings_count === 0) {
    const verdict = document.createElement('p');
    verdict.dataset.deliveryVerdict = machine;
    verdict.textContent = "Open delivery details for what Farseed checked on this machine and what it didn't. Each setup task's own result is on its task card.";
    card.append(verdict);
    if (entry.summary) deliveryDetailsButton(card, machine, 'delivery details', store);
    section.append(card);
    return;
  }
  if (delivery.fixture_limit) paragraph(card, fixtureBreak === -1 ? delivery.fixture_limit : delivery.fixture_limit.slice(0, fixtureBreak + 1));
  const verdict = document.createElement('p');
  verdict.dataset.deliveryVerdict = machine;
  verdict.textContent = delivery.verdict;
  if (delivery.verdict_is_historical && delivery.last_completed_check) paragraph(card, 'The last completed result is historical; a final demonstration is still needed.');
  card.append(verdict);
  if (isLive) paragraph(card, 'Not checked here: this version has no machine-wide delivery check (the lockdown checklist). The checks the setup runs, and their result, are on its task card.');
  if (entry.summary) deliveryDetailsButton(card, machine, 'delivery details', store);
  if (delivery.summary) {
    paragraph(card, `${delivery.findings_count} findings recorded.`);
    section.append(card);
    return;
  }
  // Tasks arrive keyed by random id, not in time order: show addresses here only when exactly one task on this machine
  // has a verdict; otherwise each task's own card shows its addresses.
  renderDeliveryTaskUrls(card, machine, store, entry);
  if (isLive) {
    const about = document.createElement('details');
    about.dataset.foldKey = JSON.stringify(['delivery-about', machine]);
    const summary = document.createElement('summary'); summary.textContent = 'About this card';
    about.append(summary);
    if (fixtureBreak !== -1) paragraph(about, delivery.fixture_limit.slice(fixtureBreak + 2));
    paragraph(about, 'Delivered covers the declared machine state and the fixed lockdown checks.');
    card.append(about);
  } else paragraph(card, 'Delivered covers the declared machine state and the fixed lockdown checks.');
  if (delivery.last_completed_check) {
    paragraph(card, 'Last recorded check against its journaled declaration:');
    paragraph(card, delivery.verdict_is_historical ? 'Last completed check (historical result):' : 'Last completed check:');
    paragraph(card, delivery.last_completed_check.result.delivered ? 'Delivered' : 'handed over with findings');
    for (const note of delivery.last_completed_check.result.notes) paragraph(card, note.service.name + ': ' + note.text);
    if (!delivery.completed_declaration_current) paragraph(card, 'The current declaration needs a re-check; the completed check used earlier values.');
  }
  if (delivery.last_check) {
    if (!delivery.last_check.result.complete) paragraph(card, 'Latest attempt incomplete; no final demonstration recorded.');
    for (const note of delivery.last_check.result.notes) {
      if (!delivery.last_check.result.complete) paragraph(card, note.service.name + ': ' + note.text);
    }
    for (const result of delivery.last_check.result.fields) paragraph(card, result.field + ': ' + result.status);
    if (!delivery.last_check.result.complete) { paragraph(card, 'Latest attempt measurements:'); rawDetails(card, delivery.last_check.measurements).dataset.deliveryMeasurements = machine; }
  }
  if (delivery.findings_unknown) paragraph(card, 'Findings unknown until a complete re-check.');
  for (const finding of delivery.findings ?? []) paragraph(card, finding.class + ': ' + finding.detail);
  for (const name of delivery.applications ?? []) {
    const application = document.createElement('section');
    application.dataset.deliveryApplication = '';
    paragraph(application, `${name} is an AI that acts on this server by itself. Farseed's promises cover what Farseed's AI does, not what ${name} does.`);
    paragraph(application, `It does not mean ${name} works`);
    card.append(application);
  }
  for (const session of delivery.subsequent_placement_sessions ?? []) paragraph(card, 'Placement since the last check in session ' + session + '; final lifecycle demonstration not supplied.');
  if (Number.isInteger(delivery.reports_count)) renderCommandHistory(card, delivery, entry, machine, store);
  const session = (store.sessions ?? []).find(s => s.session_state !== 'ended' && s.bound_set.includes(machine));
  if (!isLive && session && session.inference_limits?.state !== 'clock-withheld') {
    const button = document.createElement('button');
    button.type = 'button';
    button.dataset.deliveryCheck = machine;
    button.textContent = 'Check delivery (fixture evidence only)';
    button.addEventListener('click', () => {
      button.disabled = true;
      worker.postMessage({ delivery: { action: 'check', session: session.identity, machine } });
    });
    card.append(button);
  }
  section.append(card);
};
const bolt11AmountTenths = invoice => {
  if (typeof invoice !== 'string' || (invoice !== invoice.toLowerCase() && invoice !== invoice.toUpperCase())) return null;
  const normalized = invoice.toLowerCase();
  const separator = normalized.lastIndexOf('1');
  if (separator < 0 || separator === normalized.length - 1) return null;
  const amount = /^lnbc([0-9]+)([munp]?)$/.exec(normalized.slice(0, separator));
  if (!amount) return null;
  // Tenths of a millisat keep the p multiplier exact, including fractional millisats.
  const multiplier = {'': 1000000000000n, m: 1000000000n, u: 1000000n, n: 1000n, p: 1n};
  return BigInt(amount[1]) * multiplier[amount[2]];
};
const roundedInvoiceSats = tenths => ((tenths + 9999n) / 10000n).toLocaleString('en-US');
// The invoice's own amount, exactly: whole sats grouped, any fraction of a sat kept (tenths of a millisat).
const exactInvoiceSats = tenths => {
  const whole = (tenths / 10000n).toLocaleString('en-US');
  const fraction = (tenths % 10000n).toString().padStart(4, '0').replace(/0+$/, '');
  return fraction ? `${whole}.${fraction}` : whole;
};
const lightningMillisats = invoice => {
  if (invoice.currency !== 'BTC' || ![invoice.amount, invoice.tax].every(part => Number.isSafeInteger(part) && part >= 0)) return null;
  return {millisats: BigInt(invoice.amount) + BigInt(invoice.tax), currency: invoice.currency};
};
// ISO/IEC 18004 model 2, level L. BOLT 11 allows uppercase for alphanumeric QR encoding.
const invoiceQrMatrix = invoice => {
  const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';
  if (!/^[a-z0-9]+$/i.test(invoice) || (invoice !== invoice.toLowerCase() && invoice !== invoice.toUpperCase())) return;
  const text = invoice.toUpperCase();
  const versionInfo = [
    {version: 5, alignment: [6, 30], ecc: 26, groups: [[1, 108]]},
    {version: 10, alignment: [6, 28, 50], ecc: 18, groups: [[2, 68], [2, 69]]},
    {version: 20, alignment: [6, 34, 62, 90], ecc: 28, groups: [[3, 107], [5, 108]]},
    {version: 40, alignment: [6, 30, 58, 86, 114, 142, 170], ecc: 30, groups: [[19, 118], [6, 119]]},
  ];
  const countBits = version => version < 10 ? 9 : version < 27 ? 11 : 13;
  const dataLength = groups => groups.reduce((sum, [count, size]) => sum + count * size, 0);
  const encodedBits = Math.floor(text.length / 2) * 11 + (text.length % 2) * 6;
  const format = versionInfo.find(({version, groups}) => 4 + countBits(version) + encodedBits <= dataLength(groups) * 8);
  if (!format) return;
  const {version, alignment, ecc, groups} = format;
  const capacity = dataLength(groups);
  const bits = [];
  const append = (word, n) => {
    for (let bit = n - 1; bit >= 0; bit--) bits.push((word >>> bit) & 1);
  };
  append(2, 4);
  append(text.length, countBits(version));
  for (let i = 0; i < text.length; i += 2) {
    const a = alphabet.indexOf(text[i]);
    if (i + 1 < text.length) append(a * 45 + alphabet.indexOf(text[i + 1]), 11);
    else append(a, 6);
  }
  append(0, Math.min(4, capacity * 8 - bits.length));
  append(0, (8 - bits.length % 8) % 8);
  const data = [];
  for (let i = 0; i < bits.length; i += 8) data.push(bits.slice(i, i + 8).reduce((byte, bit) => byte * 2 + bit, 0));
  for (let i = 0; data.length < capacity; i++) data.push(i % 2 ? 0x11 : 0xec);

  // Build the Reed–Solomon generator and remainder over GF(256) for each block.
  const multiply = (a, b) => {
    let product = 0;
    while (b) {
      if (b & 1) product ^= a;
      a = (a << 1) ^ (a & 0x80 ? 0x11d : 0);
      b >>>= 1;
    }
    return product;
  };
  let generator = [1];
  for (let i = 0, root = 1; i < ecc; i++, root = multiply(root, 2)) {
    generator = [...generator, 0].map((value, index) => value ^ multiply(generator[index - 1] ?? 0, root));
  }
  const blocks = [];
  const checks = [];
  let offset = 0;
  for (const [count, length] of groups) {
    for (let i = 0; i < count; i++) {
      const block = data.slice(offset, offset + length);
      offset += length;
      blocks.push(block);
      const result = [...block, ...Array(ecc).fill(0)];
      for (let j = 0; j < length; j++) {
        const factor = result[j];
        for (let k = 1; k <= ecc; k++) result[j + k] ^= multiply(generator[k], factor);
      }
      checks.push(result.slice(length));
    }
  }
  const interleave = rows => rows[rows.length - 1].flatMap((_, index) => rows.flatMap(row => index < row.length ? [row[index]] : []));
  const codewords = [...interleave(blocks), ...interleave(checks)];

  const size = 4 * version + 17;
  const cells = Array.from({length: size}, () => new Array(size).fill(null));
  const square = (x, y, radius, color) => {
    for (let dy = -radius; dy <= radius; dy++) {
      for (let dx = -radius; dx <= radius; dx++) {
        if (cells[y + dy] && x + dx >= 0 && x + dx < size) {
          cells[y + dy][x + dx] = color(Math.max(Math.abs(dx), Math.abs(dy)));
        }
      }
    }
  };
  for (let i = 0; i < size; i++) cells[i][6] = cells[6][i] = i % 2 === 0;
  for (const [x, y] of [[3, 3], [size - 4, 3], [3, size - 4]]) square(x, y, 4, distance => distance !== 2 && distance !== 4);
  const last = alignment.at(-1);
  for (const x of alignment) {
    for (const y of alignment) {
      if ((x === 6 && (y === 6 || y === last)) || (x === last && y === 6)) continue;
      square(x, y, 2, distance => distance !== 1);
    }
  }
  // Format bits for correction level L and mask 0.
  const formatBit = bit => Boolean((0x77c4 >>> bit) & 1);
  for (let i = 0; i <= 5; i++) cells[i][8] = formatBit(i);
  cells[7][8] = formatBit(6);
  cells[8][8] = formatBit(7);
  cells[8][7] = formatBit(8);
  for (let i = 9; i < 15; i++) cells[8][14 - i] = formatBit(i);
  for (let i = 0; i < 8; i++) cells[8][size - 1 - i] = formatBit(i);
  for (let i = 8; i < 15; i++) cells[size - 15 + i][8] = formatBit(i);
  cells[size - 8][8] = true;
  if (version >= 7) {
    let remainder = version;
    for (let i = 0; i < 12; i++) remainder = (remainder << 1) ^ ((remainder >>> 11) * 0x1f25);
    const versionWord = (version << 12) | remainder;
    for (let i = 0; i < 18; i++) {
      const first = size - 11 + i % 3;
      const second = Math.floor(i / 3);
      cells[second][first] = cells[first][second] = Boolean((versionWord >>> i) & 1);
    }
  }
  let bit = 0;
  let upwards = true;
  for (let right = size - 1; right > 0; right -= 2) {
    if (right === 6) right = 5;
    for (let row = 0; row < size; row++) {
      const y = upwards ? size - 1 - row : row;
      for (let x = right; x >= right - 1; x--) {
        if (cells[y][x] !== null) continue;
        const value = ((codewords[bit >>> 3] ?? 0) >>> (7 - bit % 8)) & 1;
        cells[y][x] = Boolean(value ^ ((x + y) % 2 === 0));
        bit++;
      }
    }
    upwards = !upwards;
  }
  return cells;
};

const invoiceQr = invoice => {
  const cells = invoiceQrMatrix(invoice);
  if (!cells) return;
  const canvas = document.createElement('canvas');
  canvas.className = 'invoice-qr';
  canvas.setAttribute('role', 'img');
  canvas.setAttribute('aria-label', 'Lightning invoice QR code');
  const scale = 4;
  const quiet = 4;
  canvas.width = canvas.height = (cells.length + 2 * quiet) * scale;
  const graphic = canvas.getContext('2d');
  if (!graphic) return;
  graphic.fillStyle = '#fff';
  graphic.fillRect(0, 0, canvas.width, canvas.height);
  graphic.fillStyle = '#000';
  cells.forEach((row, y) => row.forEach((black, x) => {
    if (black) graphic.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
  }));
  return canvas;
};

const invoiceControls = (parent, savedInvoice, expires, total, machineDeadline, active = true) => {
  const wallet = document.createElement('a'); wallet.textContent = 'Open in wallet'; wallet.href = `lightning:${savedInvoice}`;
  if (machineDeadline !== undefined) {
    const guardExpired = event => {
      if (invoiceExpired(machineDeadline)) event.preventDefault();
    };
    for (const event of ['click', 'auxclick', 'contextmenu', 'dragstart']) wallet.addEventListener(event, guardExpired);
  }
  const bound = total?.currency === 'BTC' && typeof total.millisats === 'bigint' && total.millisats >= 0n ? total.millisats : null;
  const requested = bolt11AmountTenths(savedInvoice);
  let guidance = null;
  if (bound === null) {
    if (requested === null) guidance = 'The provider converted this charge at its own rate. Check the amount in your wallet.';
    else {
      const actual = exactInvoiceSats(requested);
      wallet.textContent = `Pay ${actual} sat in your wallet`;
      guidance = `The provider converted this charge into ${actual} sat at its own rate.`;
    }
  } else {
    const expectedTenths = ((bound + 999n) / 1000n) * 10000n;
    const expected = roundedInvoiceSats(expectedTenths);
    if (requested === expectedTenths) wallet.textContent = `Pay ${expected} sat in your wallet`;
    else if (requested === null) guidance = `Check that your wallet asks for ${expected} sat.`;
    else if (requested < expectedTenths) {
      const actual = exactInvoiceSats(requested);
      wallet.textContent = `Pay ${actual} sat in your wallet`;
      guidance = `This invoice asks for ${actual} sat, less than the ${expected} sat price shown above.`;
    } else {
      paragraph(parent, `Payment unavailable. This invoice asks for ${exactInvoiceSats(requested)} sat. You approved ${expected} sat.`);
      return;
    }
  }
  const copy = document.createElement('button'); copy.type = 'button'; copy.textContent = 'Copy'; copy.setAttribute('aria-label', 'Copy invoice');
  copy.addEventListener('click', async () => {
    if (invoiceExpired(machineDeadline)) return;
    try { await navigator.clipboard.writeText(savedInvoice); copy.textContent = 'Copied'; }
    catch { copy.textContent = 'Copy unavailable'; }
  });
  const remaining = document.createElement('span'); remaining.dataset.invoiceExpires = String(expires);
  remaining.textContent = `${Math.max(0, Math.ceil((expires - Date.now() / 1000) / 60))} minutes left`;
  const action = document.createElement('div'); action.className = active ? 'sticky-cta' : 'invoice-action'; action.append(wallet);
  const qr = active && invoiceQr(savedInvoice);
  if (qr) parent.append(qr);
  parent.append(copy, ' ', remaining, action);
  if (guidance) paragraph(parent, guidance);
};
let providerCloseState = {purchase: {}, enabled: false};
let refreshProviderInvoice;
const expiredCreditInvoice = 'Invoice expired. Check the payment status.';
const updateCreditCheckAction = () => {
  const button = $('credit-check');
  const primary = $('credit-invoice').hidden && !$('credit-invoices').querySelector('.sticky-cta');
  button.classList.toggle('primary', primary);
  button.parentElement.classList.toggle('sticky-cta', primary);
};
// A press that ends or abandons a purchase asks once more: only a second press within a few
// seconds acts. Returns how to withdraw the question.
const confirmPress = (button, question, act) => {
  const label = button.textContent;
  let timer;
  const disarm = () => {
    clearTimeout(timer);
    if (button.dataset.armed === undefined) return;
    delete button.dataset.armed;
    button.textContent = label;
  };
  button.addEventListener('click', () => {
    if (button.dataset.armed === undefined) {
      button.dataset.armed = '';
      button.textContent = question;
      timer = setTimeout(disarm, 8000);
      return;
    }
    disarm();
    act();
  });
  return disarm;
};
let providerStopStage;
const disarmStop = confirmPress($('provider-stop'), 'Tap again to stop this purchase',
  () => providerStopStage && providerRequest({action: 'stop', stage: providerStopStage}));
const disarmClose = confirmPress($('provider-close'), 'Tap again to close this purchase',
  () => providerRequest({action: 'close'}));
const disarmArchive = confirmPress(el('m10-purchase-archive'), 'Tap again to archive this purchase',
  () => providerRequest({action: 'stop', stage: 'first_contact'}));
const disarmCancelUnpaid = confirmPress($('provider-cancel-unpaid'), 'Tap again to cancel this unpaid order',
  () => providerRequest({action: 'stop', stage: 'unpaid_order'}));
// What the provider needs to find a paid machine this page never reached. Nothing here is secret.
const purchaseDetails = store => {
  const purchase = store.procurement ?? {};
  const selected = purchase.approved_selection ?? purchase.selection;
  return [
    'A paid server never became reachable.',
    `Provider: ${purchase.origin ?? 'unavailable'}`,
    `Provider account (public identity): ${store.provider_configuration?.account ?? 'unavailable'}`,
    `Machine at the provider: ${purchase.vm_id ?? 'unavailable'}`,
    purchase.duplicate_orders?.length ? `Spare machines at the provider: ${purchase.duplicate_orders.join(', ')}` : '',
    `Payment: ${purchase.payment?.id ?? 'unavailable'}`,
    `Paid at: ${purchase.paid_at ? new Date(purchase.paid_at * 1000).toISOString() : 'unavailable'}`,
    selected ? `Server: ${selected.offer?.name ?? 'unavailable'}, ${selected.offer?.region?.name ?? 'region unavailable'}, ${selected.image?.distribution} ${selected.image?.flavour} ${selected.image?.version}` : '',
    'Problem: the machine was paid for, and its SSH host key was not published within three hours, so it was never contacted.',
  ].filter(Boolean).join('\n');
};
el('m10-purchase-copy').addEventListener('click', async () => {
  const details = el('m10-purchase-details');
  details.value = purchaseDetails(renderedReport ?? {});
  details.hidden = false;
  try {
    await navigator.clipboard.writeText(details.value);
    el('m10-purchase-copy-status').textContent = 'Details copied.';
  } catch {
    details.focus();
    details.select();
    el('m10-purchase-copy-status').textContent = 'Copy the selected details.';
  }
});
// The worker takes deployment settings only before it opens the store, so settings that load on a
// later try reach a new worker, which starts locked.
const retryDefaults = async button => {
  button.disabled = true;
  $('defaults-status').textContent = 'Reading deployment defaults…';
  defaultsReady = loadDefaults();
  const material = await defaultsReady;
  button.disabled = false;
  // Nothing loaded, whether the read failed or the host has no settings: the vault stays as it is.
  if (!material.fields) {
    render(taskDetailsStore ?? {state: 'starting'}, true);
    return;
  }
  defaultsPublished = false;
  if (!worker || renderedReport?.state === 'lost') { el('m10-load-retry').click(); return; }
  lock();
  unlockNotice = 'The site settings loaded. Unlock to continue.';
};
el('m10-defaults-retry').addEventListener('click', event => retryDefaults(event.currentTarget));
const updateProviderClose = () => {
  const {purchase, enabled} = providerCloseState;
  const closeEligible = Boolean(purchase.vm_id) && !purchase.target && !purchase.invoice_recovery_blocked && (!purchase.payment || (purchase.payment.is_paid === false && invoiceExpired(providerInvoiceDeadline(purchase))));
  const cancelUnpaidEligible = purchase.can_cancel_unpaid === true && Boolean(purchase.phase) && !purchase.vm_id && !purchase.payment && !purchase.target;
  $('provider-close').hidden = !closeEligible;
  $('provider-close').disabled = !enabled || !closeEligible;
  $('provider-stop').hidden = !purchase.stop;
  $('provider-stop').disabled = !enabled || !purchase.stop;
  $('provider-cancel-unpaid').hidden = !cancelUnpaidEligible;
  $('provider-cancel-unpaid').disabled = !enabled || !cancelUnpaidEligible;
  if ($('provider-close').hidden || $('provider-close').disabled) disarmClose();
  if ($('provider-stop').hidden || $('provider-stop').disabled) disarmStop();
  if ($('provider-cancel-unpaid').hidden || $('provider-cancel-unpaid').disabled) disarmCancelUnpaid();
};
setInterval(() => {
  workspace.tick();
  refreshProviderInvoice?.();
  for (const controls of $('credit-invoices').querySelectorAll('[data-credit-pay-until]')) {
    if (invoiceExpired(Number(controls.dataset.creditPayUntil))) {
      controls.textContent = expiredCreditInvoice;
      delete controls.dataset.creditPayUntil;
      updateCreditCheckAction();
    }
  }
  for (const node of document.querySelectorAll('[data-invoice-expires]')) node.textContent = `${Math.max(0, Math.ceil((Number(node.dataset.invoiceExpires) - Date.now() / 1000) / 60))} minutes left`;
  updateProviderClose();
  // Unchanged payment-timer reports skip render, so time-based progress lines (an invoice expiring) refresh here.
  if (renderedReport !== undefined) renderProgress(renderedReport);
}, 1000);
const wholeSats = amount => Math.round(amount).toLocaleString('en-US');
const creditBalanceText = credit => {
  const rate = creditUsdPerSat(credit);
  return credit?.balance_text && rate !== null && Number.isFinite(credit.balance)
    ? `${credit.balance_text} (≈ ${wholeSats(credit.balance / rate)} sat)` : credit?.balance_text;
};
const updateCreditAmount = credit => {
  const input = $('credit-amount');
  const output = $('credit-amount-value');
  const rate = creditUsdPerSat(credit);
  const sat = input.valueAsNumber;
  const valid = input.validity.valid && Number.isFinite(sat);
  document.getElementById('m4-credit-estimate').textContent = valid ? `Invoice amount: ${wholeSats(sat)} sats (about $${estimatedUsd(sat, credit)})` : '';
  output.hidden = rate === null || !valid;
  output.textContent = output.hidden ? '' : `${wholeSats(sat)} sat ≈ ${(sat * rate).toFixed(2)} USD`;
};
const renderCredit = (store, enabled) => {
  const credit = store.credit;
  const rate = creditUsdPerSat(credit);
  $('credit-guidance').textContent = 'The standard setup needs no AI credit. Credit pays for work you ask the AI to do; each task uses a different amount, so this page gives no estimate. Unused credit stays in your account.';
  $('credit-rate').textContent = rate === null ? 'The sat equivalent shows here after your first top-up.' : 'Estimates use the rate from your last top-up.';
  updateCreditAmount(credit);
  const invoices = credit?.invoices ?? [];
  const latest = invoices.at(-1);
  const unresolved = creditInvoicePending(latest);
  document.getElementById('m4-credit-presets').hidden = unresolved;
  $('credit-invoice').hidden = unresolved;
  $('credit-invoice').disabled = !enabled || Boolean(unresolved);
  $('credit-invoice').textContent = ['expired_unpaid','abandoned'].includes(latest?.outcome) ? 'Get a new invoice' : 'Get payment invoice';
  $('credit-check').hidden = !credit?.account;
  $('credit-check').disabled = !enabled;
  $('credit-configure').disabled = !enabled || !credit?.can_start;
  $('credit-details').textContent = latest ? `Last saved status: ${latest.last_status}` : '';
  const slot = $('credit-invoices'); slot.replaceChildren();
  const leftover = credit?.leftover;
  if (leftover?.count > 0 || leftover?.incomplete) {
    const row = document.createElement('section'); row.dataset.creditLeftover = leftover.note ?? '';
    if (leftover.count > 0) {
      const keys = leftover.count === 1 ? 'An AI key left over from an ended session is' : `${leftover.count} AI keys left over from ended sessions are`;
      paragraph(row, `${keys} still active. Revoke stops ${leftover.count === 1 ? 'it' : 'them'} from being used.`);
    }
    if (leftover.incomplete) paragraph(row, 'The AI key list was incomplete. An AI key left over from an ended session may not be listed.');
    if (leftover.count > 0) {
      const note = ({unknown: "Farseed couldn't confirm the revoke. Press Revoke to check again.", not_revoked: 'Nothing was revoked. Try again.', unread: "Couldn't reach the AI credit service, so nothing was revoked. Try again."})[leftover.note];
      if (note) paragraph(row, note);
      const send = snapshotWorker(); const button = document.createElement('button'); button.type = 'button'; button.textContent = 'Revoke'; button.disabled = !enabled;
      button.addEventListener('click', () => { button.disabled = true; send.postMessage({credit_request: {action: 'revoke_leftover', line: leftover.line}}); });
      row.append(button);
    }
    slot.append(row);
  }
  const creditOutcomeText = outcome => ({
    abandoned: 'Invoice marked abandoned.',
    pending: 'Waiting for external payment.',
    paid: 'Payment seen; inference credit read.',
    expired_unpaid: 'This invoice expired unpaid, according to the credit service.',
    unknown: 'Payment status unknown.',
    seen: 'Payment seen; balance not read yet.',
  })[outcome];
  const earlier = invoices.slice(0, -1);
  if (earlier.length) {
    const history = detailFold(slot, `Earlier invoices (${earlier.length})`, ['credit-history']);
    for (const invoice of earlier) {
      const item = paragraph(history, `${invoice.amount_sat} sat. ${creditOutcomeText(invoice.outcome)}`);
      item.className = 'hint';
    }
  }
  if (latest) {
    const row = document.createElement('section'); row.className = 'step'; row.dataset.creditInvoice = latest.id;
    paragraph(row, `${latest.amount_sat} sat. ${creditOutcomeText(latest.outcome)}`);
    if (creditInvoicePending(latest) && latest.outcome !== 'seen') {
      const deadline = latest.expires_at * 1000;
      if (invoiceExpired(deadline)) paragraph(row, expiredCreditInvoice);
      else {
        const controls = document.createElement('div');
        controls.dataset.creditPayUntil = String(deadline);
        invoiceControls(controls, latest.bolt11, latest.expires_at, {millisats: BigInt(latest.amount_sat) * 1000n, currency: 'BTC'},
          deadline, true);
        row.append(controls);
      }
    }
    slot.append(row);
  }
  updateCreditCheckAction();
};
$('credit-amount').addEventListener('input', () => updateCreditAmount(renderedReport?.credit));
$('credit-invoice').addEventListener('click', () => {
  $('credit-invoice').disabled = true;
  worker.postMessage({credit_request:{action:'invoice',amount:Number($('credit-amount').value)}});
});
$('credit-check').addEventListener('click', () => worker.postMessage({credit_request:{action:'check'}}));
$('credit-configure').addEventListener('click', () => worker.postMessage({credit_request:{action:'configure',endpoint:$('poc-endpoint').value,model:$('poc-model').value}}));

let providerCatalogue = null;
let providerCompletedMachine = null;
let providerMachineTyped = false;
$('provider-machine').addEventListener('input', () => { providerMachineTyped = true; });
let providerSelectionDirty = true;
// The quote asked for the choice on the screen; a change of the choice drops it.
let quoteRequest;
let providerReviewToken = null;
let providerDisplayedBilling = null;
// The order and terms for which the invoice was last asked: changed terms come back in place of the invoice.
let invoiceAsked = null;
let providerDisplayedSelection = null;
let providerDisplayedScope = null;
const providerRequest = action => worker.postMessage({provider_request: action});
const updateProviderResources = () => {
  const custom = $('provider-offer').value.startsWith('custom:');
  $('provider-resources-field').hidden = !custom;
  const details = el('m2-resources');
  details.hidden = !custom;
  if (!custom) details.open = false;
  $('provider-size-override').hidden = !custom || !$('provider-resources').value.trim();
};
const readableMoney = (amount, currency) => {
  const unit = currency === 'BTC' ? 'millisats' : `${currency} cents`;
  const raw = `${amount} ${unit}`;
  if (!Number.isSafeInteger(amount) && typeof amount !== 'bigint') return raw;
  const value = BigInt(amount);
  if (currency === 'BTC') {
    const sat = value / 1000n + (value % 1000n > 0n ? 1n : 0n);
    return `${sat.toLocaleString('en-US')} sat (${raw})`;
  }
  const absolute = value < 0n ? -value : value;
  const decimal = `${value < 0n ? '-' : ''}${absolute / 100n}.${String(absolute % 100n).padStart(2, '0')}`;
  return `${decimal} ${currency} (${raw})`;
};
// A ready size as its card names it. The provider's own name for the offer is needed only where two share a region.
const sizeTitle = (offer, name) => {
  const shared = (providerCatalogue?.offers.custom_template ?? []).some(other =>
    other.id !== offer.id && other.interval_type !== 'hour' && other.region?.name === offer.region?.name);
  return [name, shared && offer.name, offer.region?.name].filter(Boolean).join(' · ');
};
// The provider's name for a system in the spelling people know. Only for display.
const systemName = ({distribution, flavour, version}) => `${({ubuntu: 'Ubuntu', debian: 'Debian', archlinux: 'Arch Linux'})[distribution] ?? distribution} ${flavour} ${version}`;
const sameResources = (...sizes) => new Set(sizes.map(size => JSON.stringify(Object.entries(size).sort()))).size === 1;
const shortMoney = (amount, currency) => {
  if (!Number.isSafeInteger(amount) && typeof amount !== 'bigint') return `${amount} ${currency === 'BTC' ? 'msat' : currency}`;
  const value = BigInt(amount);
  if (currency === 'BTC') {
    const sat = value / 1000n + (value % 1000n > 0n ? 1n : 0n);
    return `${sat.toLocaleString('en-US')} sat`;
  }
  const absolute = value < 0n ? -value : value;
  return `${value < 0n ? '-' : ''}${absolute / 100n}.${String(absolute % 100n).padStart(2, '0')} ${currency}`;
};
const shortInterval = (amount, type) => {
  const unit = ({ year: 'yr', month: 'mo', day: 'day', hour: 'hr' })[type];
  if (unit && Number.isSafeInteger(amount) && amount >= 1) {
    return amount === 1 ? `/ ${unit}` : `/ ${amount} ${type}s`;
  }
  return `${amount} ${type}`;
};
const boundInvoiceTotal = invoice => {
  const parts = [invoice.amount, invoice.tax];
  if (!parts.every(Number.isSafeInteger)) return parts.join(' + ');
  return parts.reduce((sum, part) => sum + BigInt(part), 0n);
};
// What to say when the provider's terms are not those the invoice was asked for.
const changedTerms = (before, now) => {
  if (JSON.stringify(before) === JSON.stringify(now)) return undefined;
  const totals = [before, now].map(terms => [boundInvoiceTotal(terms), terms.currency]);
  let [earlier, current] = totals.map(total => shortMoney(...total));
  if (earlier === current) [earlier, current] = totals.map(total => readableMoney(...total));
  return (earlier === current ? 'The provider changed the terms of this price.' : `The provider changed the price from ${earlier} to ${current}.`)
    + ' Nothing is charged yet: press Get Lightning invoice again to accept this.';
};
const readableInterval = (amount, type) => {
  if (['year', 'month', 'day', 'hour'].includes(type) && Number.isSafeInteger(amount) && amount >= 1) {
    return amount === 1 ? `per ${type}` : `per ${amount} ${type}s`;
  }
  return `${amount} ${type}`;
};
const readableSize = bytes => {
  if (!Number.isSafeInteger(bytes) || bytes < 0) return `${bytes} bytes`;
  const unit = bytes >= 1024 ** 3 ? 'GB' : 'MB';
  const size = bytes / 1024 ** (unit === 'GB' ? 3 : 2);
  return `${Number.isInteger(size) ? size : size.toFixed(1)} ${unit}`;
};
const readableCpus = count => `${count} ${count === 1 ? 'CPU' : 'CPUs'}`;
const readableDuration = seconds => {
  if (Number.isSafeInteger(seconds) && seconds > 0) {
    if (seconds % 86400 === 0) return `${seconds / 86400} days`;
    if (seconds % 3600 === 0) return `${seconds / 3600} hours`;
  }
  return `${seconds} seconds`;
};
const renderPurchaseHistoryRows = (body, count) => {
  body.replaceChildren();
  if (!purchaseHistory) return;
  const {page, error, purchases} = purchaseHistory;
  if (error) paragraph(body, 'Earlier purchases could not be shown. Close and reopen to try again.');
  else if (!purchases) paragraph(body, 'Loading earlier purchases…');
  for (const row of purchases ?? []) {
    const payment = row.is_paid === true ? 'paid' : row.is_paid === false ? 'not recorded as paid' : 'unknown';
    const saved = row.target_saved === true ? 'yes' : row.target_saved === false ? 'no' : 'unknown';
    paragraph(body, `${row.machine ?? 'Machine withheld'}: Purchase completed. Provider: ${row.origin ?? 'unknown'}. VM: ${row.vm_id ?? 'unknown'}. Payment: ${row.payment_id ?? 'none'} (${payment}). Target saved: ${saved}.`);
  }
  const pages = Math.ceil(count / purchaseHistoryPageSize);
  if (pages > 1) {
    paragraph(body, `Page ${page + 1} of ${pages}`);
    for (const [offset, label] of [[-1, 'Previous page'], [1, 'Next page']]) {
      const button = document.createElement('button');
      const next = page + offset;
      button.type = 'button';
      button.textContent = label;
      button.dataset.purchaseHistoryPage = String(next);
      button.disabled = next < 0 || next >= pages;
      button.addEventListener('click', () => {
        readPurchaseHistory(next);
        renderPurchaseHistoryRows(body, count);
      });
      body.append(button);
    }
  }
};

const renderPurchaseHistory = (parent, store) => {
  const count = earlierPurchaseCount(store.procurement);
  if (!count) return;
  const details = detailFold(parent, `Earlier purchases (${count})`, ['purchase-completed']);
  details.dataset.purchaseHistory = '';
  const body = document.createElement('div');
  details.append(body);
  const available = sessionHistoryAvailable(store);
  details.open = available && (rawFoldChoices.get(details.dataset.foldKey) ?? false);
  if (!details.open) purchaseHistory = undefined;
  else if (!purchaseHistory) readPurchaseHistory(0);
  renderPurchaseHistoryRows(body, count);
  details.addEventListener('toggle', () => {
    if (!details.isConnected || !available) return;
    if (details.open === Boolean(purchaseHistory)) return;
    if (details.open) readPurchaseHistory(0);
    else purchaseHistory = undefined;
    renderPurchaseHistoryRows(body, count);
  });
};

// The page chooses and displays terms. Only the worker can sign a pass action.
let passSequence = 0;
let rental;
// Relay questions of the second provider that wait for their answer.
const relayAsked = new Map();
// The request of a pressed order button until it is settled, and the purchase it started from.
let ordering;
let orderRequests = 0;
// The saved purchase that was read again because no answer came.
let orderUnanswered;
let relayRecheck = false;
const PASS_EXPIRY_WARN_SECS = 7 * 86400;
let passTimer;
// The servers whose registration the relay confirmed in this unlock.
let recordedHandovers = new Set();
let pendingHandover;
let handoverTimer;
let relayRouteSet = false;
// The holder picked the project route in this unlock, by selecting it or ordering through it.
let projectChosen = false;
let relayDraft;
let capacityHold;
let orderBlocked = true;
let passState = {};
// The read of the server's offer that a pressed "Buy relay pass" waits for.
let passOffer;
// The price line of the order review: the server's rent, and the pass its relay still needs.
let firstCost;
let renewalState = {};
let renewalTimer;
// The saved pass's own status, checked whichever route the order review shows.
let savedPass = {};
let savedPassCheckAt;
const SAVED_PASS_RECHECK_MS = 10 * 60 * 1000;
const passMode = () => $('pass-mode').value;
const projectPass = () => passMode() === 'publisher' && publisherRelay !== null;
const paidPass = () => projectPass() || passMode() === 'direct';
const passUrl = () => projectPass() ? publisherRelay.url : $('provider-relay').value;
function formatPassDuration(secs) {
  return secs % 86400 ? secs + ' seconds' : secs === 86400 ? '1 day' : secs / 86400 + ' days';
}
function formatPassTime(unixSecs) {
  return Number.isFinite(unixSecs) && unixSecs > 0 ? new Date(unixSecs * 1000).toLocaleString() : '';
}
function affectedPaidServers(savedUrl) {
  if (!savedUrl) return [];
  const listed = renderedReport?.provider_configuration?.paid_relay_servers;
  if (Array.isArray(listed)) return listed;
  return (renderedReport?.poc_targets ?? [])
    .filter(target => target.profile === 'paid-v2' && target.relay === savedUrl)
    .map(target => target.machine);
}
function deliverySummaryText(store) {
  const purchase = store?.procurement;
  if (!purchase?.phase) return '';
  const vmLabel = purchase.vm_id != null ? 'VM #' + purchase.vm_id : 'machine';
  switch (purchase.phase) {
    case 'approved':
    case 'registered':
      return 'Payment: Unpaid. Server: Not created yet. Relay: Pending server creation. Press Create the server to continue, or Cancel unpaid order to start over.';
    case 'terms_changed':
      return 'Payment: Unpaid. Server: Not created yet (offer terms changed). Relay: Pending server creation. Review and approve the new terms, or Cancel unpaid order to start over.';
    case 'registration_uncertain':
      return 'Payment: Unpaid. Server: Not created yet (access-key registration unconfirmed). Relay: Pending server creation. Press Check the order again, or Cancel unpaid order to start over without creating a server.';
    case 'email_verification':
      return 'Payment: Unpaid. Server: Not created yet (waiting for provider email verification). Relay: Pending server creation. Open the verification link and press Check again, request a new link, or Cancel unpaid order to start over.';
    case 'create_uncertain':
      return 'Payment: Unpaid. Server: Creation outcome unconfirmed (single-send held; no duplicate order will be sent). Relay: Pending server creation. Press Check the order again; if no server appears after 5 minutes, Stop this purchase becomes available.';
    case 'initial_invoice':
      return 'Payment: Unpaid. Server: Created (' + vmLabel + '). Relay: Pending payment and server fingerprint. Press Get Lightning invoice to pay, or Close purchase once the provider removes the unpaid server (about an hour after ordering).';
    case 'invoice_uncertain':
      return (purchase.invoice_recovery_blocked
        ? 'Payment: Unconfirmed (paused; do not pay another invoice).'
        : 'Payment: Unpaid or invoice unconfirmed.')
        + ' Server: Created (' + vmLabel + '). Relay: Pending payment. Press Check the order again, or use Stop/Close when available below.';
    case 'payment_readiness': {
      const pay = purchase.payment;
      if (pay?.is_paid) {
        if (store?.readiness?.expired) {
          return 'Payment: Paid. Server: Created (' + vmLabel + '), server fingerprint wait expired after three hours. Relay: Not recorded. Copy details for the provider to keep the server or request a refund, then archive this purchase.';
        }
        return 'Payment: Paid. Server: Created (' + vmLabel + '), waiting for its published server fingerprint. Relay: Pending server fingerprint. Press Check server status to refresh now; your paid order stays saved across reloads.';
      }
      if (invoiceExpired(invoiceDeadline(purchase))) {
        return 'Payment: Unpaid (invoice expired). Server: Created (' + vmLabel + '). Relay: Pending payment. If you already paid, press Check now. Otherwise nothing was charged — once the provider removes the unpaid server (about an hour after ordering), press Close purchase to start over.';
      }
      return 'Payment: Unpaid (invoice awaiting payment). Server: Created (' + vmLabel + '). Relay: Pending payment. Pay the Lightning invoice above, or press Check now if you already paid.';
    }
    case 'handed_off':
      if (purchase.target?.profile === 'paid-v2') {
        if (recordedHandovers.has(purchase.machine) || purchase.relay_recorded === true) {
          return 'Payment: Paid. Server: Ready (' + purchase.machine + '). Relay: Recorded. Start setup on ' + purchase.machine + '.';
        }
        return 'Payment: Paid. Server: Ready (' + purchase.machine + ', server fingerprint saved). Relay: Recording pending. Wait for confirmation or press Retry handover.';
      }
      return 'Payment: Paid. Server: Ready (' + purchase.machine + '). Relay: Manual relay. Start setup on ' + purchase.machine + '.';
    default:
      return '';
  }
}
function renderDeliverySummary(store = renderedReport) {
  const node = $('provider-delivery-summary');
  const text = deliverySummaryText(store);
  node.hidden = !text;
  node.textContent = text;
}
// Only a pass bought through the project route follows the project relay to a new address.
// A direct pass, or one from a build that did not record its route, renews where it is, also
// when its relay is the project relay in this build.
function projectRollover() {
  const config = renderedReport?.provider_configuration;
  return Boolean(config?.paid_relay && publisherRelay && publisherRelay.url !== config.paid_relay
    && config.paid_relay_route === 'publisher');
}
function renewalRouteFor(url) {
  const config = renderedReport?.provider_configuration;
  if (url && url === config?.pending_paid_relay) return config.pending_paid_relay_route ?? 'direct';
  if (url && url === config?.paid_relay) return config.paid_relay_route ?? 'direct';
  return publisherRelay !== null && url === publisherRelay.url ? 'publisher' : 'direct';
}
// A renewal through the project route: its operator must be the one this build names.
function projectRenewal(url) {
  return publisherRelay !== null && url === publisherRelay.url && renewalRouteFor(url) === 'publisher';
}
function renewalTargetUrl() {
  const saved = renderedReport?.provider_configuration?.paid_relay;
  const pendingUrl = renderedReport?.provider_configuration?.pending_paid_relay;
  if (pendingUrl) return pendingUrl;
  if (renewalState.url) return renewalState.url;
  if (projectRollover()) return publisherRelay.url;
  return saved || '';
}
// Cancel discards the replacement pass, so it waits while an invoice for it could still be paid.
function renewalCancellable() {
  const config = renderedReport?.provider_configuration;
  if (config?.pending_paid_relay && config.pending_paid_relay === renewalState.url) {
    return config.pending_paid_relay_cancellable === true;
  }
  return !renewalState.staged;
}
// The server a paid replacement can never carry. The vault names it only once the relay has shown
// the replacement paid with no free slot and refused that server's current address. Once the relay
// reports the replacement ended, it is cancelled instead.
function renewalUnfit() {
  if (['expired', 'revoked'].includes(renewalState.status)) return null;
  const config = renderedReport?.provider_configuration;
  return config?.pending_paid_relay && config.pending_paid_relay === renewalState.url
    ? config.pending_paid_relay_unfit ?? null : null;
}
// Steps that end a staged renewal: with the reply lost, the vault's report tells whether they did.
const RENEWAL_ENDS = ['activate', 'cancel_renewal', 'discard_renewal'];
function endRenewal(op, saved) {
  renewalState = {notice: (op === 'discard_renewal' ? 'Full replacement pass discarded.' : 'Renewal cancelled.')
    + ' Your existing relay pass at ' + saved + ' ' + savedPassKept() + '.'
    + (op === 'discard_renewal' ? ' A new renewal starts with free destination slots.' : '')};
  renderPassAlert();
}
function savedPassKept() {
  return savedPass.status === 'blocked' && ['expired', 'revoked'].includes(savedPass.reason) || savedPass.expires * 1000 <= Date.now()
    ? 'stays saved' : 'remains active';
}
// The servers a replacement pass registers, as the vault lists them while one is staged.
function renewalApproved() {
  const config = renderedReport?.provider_configuration;
  return new Set(config?.pending_paid_relay === renewalState.url
    ? config.pending_paid_relay_approved ?? []
    : renewalState.approved ?? []);
}
function renewalDisclosure(url, terms, servers) {
  const project = projectRenewal(url);
  return (project ? publisherRelay.operator : terms.operator) + ' at ' + url
    + ' sees which key reaches which servers and when. Best effort only. No uptime or permanence guarantee.'
    + (project ? ' This build includes this address. It provides no signed continuity or withdrawal. If the relay moves and its old domain stops serving it, older builds lose access to the project relay until replaced.' : '')
    + (servers.length ? ' The replacement pass registers ' + servers.join(', ') + ' at their current addresses.' : '');
}
function renderPassAlert() {
  const saved = renderedReport?.provider_configuration?.paid_relay;
  const pendingUrl = renderedReport?.provider_configuration?.pending_paid_relay;
  const alertBox = $('pass-alert');
  const alertText = $('pass-alert-text');
  const serversLine = $('pass-alert-servers');
  const renewBtn = $('pass-renew');
  const renewalBox = $('pass-renewal');
  const renewalText = $('pass-renewal-text');
  const renewalBuy = $('pass-renewal-buy');
  const renewalWallet = $('pass-renewal-wallet');
  const renewalRetry = $('pass-renewal-retry');
  const renewalCancel = $('pass-renewal-cancel');
  const renewalDiscard = $('pass-renewal-discard');
  const renewalDisclosureText = $('pass-renewal-disclosure');
  const renewalApprove = $('pass-renewal-approve');
  const renewalApproval = $('pass-renewal-approval');
  if (!saved) {
    alertBox.hidden = true;
    renewalBox.hidden = true;
    return;
  }
  const affected = affectedPaidServers(saved);
  const domainRollover = projectRollover();
  const blockers = renderedReport?.provider_configuration?.paid_relay_blocked ?? [];
  const statusForSaved = savedPass.url === saved && savedPass.status ? savedPass : null;
  const secsLeft = statusForSaved?.status === 'active' && Number.isFinite(statusForSaved.expires)
    ? statusForSaved.expires - Date.now() / 1000
    : null;
  const expiringSoon = secsLeft !== null && secsLeft > 0 && secsLeft < PASS_EXPIRY_WARN_SECS;
  const full = statusForSaved?.status === 'blocked' && statusForSaved.reason === 'full';
  const expired = (secsLeft !== null && secsLeft <= 0)
    || statusForSaved?.status === 'blocked' && statusForSaved.reason === 'expired';
  const revoked = statusForSaved?.status === 'blocked' && statusForSaved.reason === 'revoked';
  const renewalRunning = Boolean(renewalState.active || pendingUrl);
  const needsAlert = expiringSoon || full || expired || revoked || domainRollover || renewalRunning || Boolean(renewalState.notice);
  alertBox.hidden = !needsAlert;
  if (!needsAlert) {
    renewalBox.hidden = true;
    return;
  }
  const until = formatPassTime(statusForSaved?.expires);
  if (renewalState.notice && !renewalRunning && !expiringSoon && !full && !expired && !revoked && !domainRollover) {
    alertText.textContent = renewalState.notice;
  } else if (expired) {
    alertText.textContent = (until ? 'Relay pass expired on ' + until + '.' : 'Relay pass expired.')
      + ' Existing server records and keys are kept. Renew pass to restore relay access.';
  } else if (revoked) {
    alertText.textContent = 'Relay pass was revoked. Existing server records and keys are kept. Renew pass to restore relay access.';
  } else if (full) {
    alertText.textContent = 'Relay pass is out of destination slots (0 left' + (until ? ', active until ' + until : '')
      + '). Renew pass to add servers without dropping existing access.';
  } else if (expiringSoon) {
    const daysLeft = Math.max(1, Math.ceil(secsLeft / 86400));
    alertText.textContent = 'Relay pass expires on ' + until + ' (about ' + daysLeft + (daysLeft === 1 ? ' day' : ' days')
      + ' left). Renew pass before servers lose relay access.';
  } else if (domainRollover) {
    alertText.textContent = 'This build uses a new project relay (' + publisherRelay.url
      + '). Your saved pass at ' + saved + ' stays active until a replacement pass is paid and servers are registered on it.';
  } else if (renewalRunning) {
    alertText.textContent = 'Relay pass renewal in progress. Your saved pass at ' + saved + ' stays active until the replacement pass is ready.';
  } else {
    alertText.textContent = renewalState.notice ?? '';
  }
  // A cutover changes the vault's relay key, so a server that uses it without the pass blocks renewal.
  if (blockers.length && !renewalRunning) {
    alertText.textContent += ' Renewal would disconnect ' + blockers.join(', ') + ', which '
      + (blockers.length === 1 ? 'uses' : 'use') + ' the current relay key without the paid relay pass. Remove or re-pair '
      + (blockers.length === 1 ? 'it' : 'them') + ' before renewing.';
  }
  serversLine.hidden = !affected.length;
  serversLine.textContent = affected.length ? 'Affected servers: ' + affected.join(', ') + '.' : '';
  const canStartRenew = !renewalRunning && !blockers.length && (expiringSoon || full || expired || revoked || domainRollover);
  renewBtn.hidden = !canStartRenew;
  renewBtn.disabled = !canStartRenew;
  renewBtn.textContent = domainRollover && !expired && !revoked && !full && !expiringSoon
    ? 'Roll over to new project relay'
    : 'Renew pass';
  renewalBox.hidden = !renewalRunning;
  if (!renewalRunning) {
    renewalBuy.hidden = renewalWallet.hidden = renewalRetry.hidden = renewalCancel.hidden = renewalDiscard.hidden = true;
    renewalDisclosureText.hidden = renewalApproval.hidden = true;
    renewalApprove.checked = false;
    renewalWallet.removeAttribute('href');
    renewalText.textContent = '';
    return;
  }
  renewalText.textContent = renewalState.message ?? ('Checking replacement relay at ' + renewalState.url + '…');
  // TRU-A2: the operator, origin, topology and affected servers are approved before buying or registering.
  const approving = renewalState.step === 'quote' || renewalState.step === 'approve';
  renewalDisclosureText.hidden = renewalApproval.hidden = !approving;
  renewalDisclosureText.textContent = approving ? renewalState.disclosure ?? '' : '';
  if (!approving) renewalApprove.checked = false;
  renewalBuy.hidden = !approving;
  renewalBuy.textContent = renewalState.step === 'approve' ? 'Approve and register servers' : 'Buy replacement pass';
  renewalBuy.disabled = Boolean(renewalState.busy) || !approving || !renewalApprove.checked;
  renewalWallet.hidden = !renewalState.invoice;
  if (renewalState.invoice) renewalWallet.href = 'lightning:' + renewalState.invoice;
  else renewalWallet.removeAttribute('href');
  renewalRetry.hidden = renewalState.step !== 'retry';
  renewalRetry.disabled = Boolean(renewalState.busy);
  renewalCancel.hidden = !renewalCancellable();
  renewalCancel.disabled = Boolean(renewalState.busy);
  // Two presses: discarding gives up a pass that was paid for.
  renewalDiscard.hidden = !renewalUnfit();
  renewalDiscard.disabled = Boolean(renewalState.busy);
  renewalDiscard.textContent = renewalState.discardArmed ? 'Discard it and give up its payment' : 'Discard full replacement';
}
function sendRenewal(op, extra = {}) {
  const url = renewalState.url;
  if (!worker || document.hidden || !url) return;
  clearTimeout(renewalTimer);
  const id = ++passSequence;
  renewalState = {...renewalState, op, id, busy: true, discardArmed: false};
  renderPassAlert();
  worker.postMessage({relay_pass: {id, request: {url, op, renewal: true, ...extra}}});
  renewalTimer = setTimeout(() => receivePass(id, {status: 'unavailable'}), 18000);
}
// The vault is the authority on a staged renewal. A cutover or cancel whose reply was lost, for
// example while the page was hidden, shows in its report: the replacement is gone from it.
function reconcileRenewal() {
  const config = renderedReport?.provider_configuration;
  if (!renewalState.active || !config || !('paid_relay' in config)) return false;
  if (config.pending_paid_relay === renewalState.url) {
    renewalState.index = config.pending_paid_relay_index;
    return false;
  }
  if (config.pending_paid_relay || !renewalState.staged || !Number.isSafeInteger(renewalState.index)) return false;
  clearTimeout(renewalTimer);
  if (config.paid_relay === renewalState.url && config.paid_relay_index === renewalState.index) finishRenewal();
  else endRenewal(renewalState.op, config.paid_relay);
  return true;
}
function finishRenewal() {
  const newUrl = renewalState.url;
  renewalState = {notice: 'Relay pass renewed. Existing servers now use ' + newUrl + '. Export your server list again so a restore uses the new pass.'};
  if (projectRenewal(newUrl)) {
    $('pass-mode').value = 'publisher';
    projectChosen = true;
  } else {
    $('pass-mode').value = 'direct';
    $('provider-relay').value = newUrl;
  }
  savedPass = {};
  clearPass();
  showPass();
  renderPassAlert();
}
function startPassRenewal(targetUrl = renewalTargetUrl()) {
  const saved = renderedReport?.provider_configuration?.paid_relay;
  if (!saved || !targetUrl) return;
  clearTimeout(renewalTimer);
  const config = renderedReport?.provider_configuration;
  const pendingUrl = config?.pending_paid_relay;
  const recorded = new Set(config?.pending_paid_relay_recorded ?? []);
  renewalState = {
    active: true,
    url: targetUrl,
    staged: pendingUrl === targetUrl,
    index: pendingUrl === targetUrl ? config.pending_paid_relay_index : undefined,
    recorded,
    step: 'checking',
    message: 'Checking replacement relay at ' + targetUrl + '… Your current pass at ' + saved + ' stays active.',
  };
  sendRenewal('status');
}
// Servers at one address share a destination slot on the relay.
function destinationCount(machines) {
  const hosts = new Map((renderedReport?.poc_targets ?? []).map(target => [target.machine, target.host]));
  return new Set(machines.map(name => hosts.get(name) ?? name)).size;
}
function continueRenewalRegistration(remainingSlots) {
  const config = renderedReport?.provider_configuration;
  const saved = config?.paid_relay;
  const affected = affectedPaidServers(saved);
  // While the vault holds the replacement, its registrations at each server's current address count.
  const recorded = config?.pending_paid_relay === renewalState.url && Array.isArray(config.pending_paid_relay_recorded)
    ? new Set(config.pending_paid_relay_recorded)
    : new Set(renewalState.recorded ?? []);
  renewalState.recorded = recorded;
  const remainingServers = affected.filter(name => !recorded.has(name));
  const unapproved = remainingServers.filter(name => !renewalApproved().has(name));
  if (unapproved.length) {
    renewalState = {
      ...renewalState,
      id: null,
      busy: false,
      step: 'approve',
      invoice: undefined,
      pendingApproval: unapproved,
      disclosure: renewalDisclosure(renewalState.url, renewalState.terms ?? {operator: config?.paid_relay_operator ?? 'The relay operator'}, unapproved),
      message: unapproved.join(', ') + (unapproved.length === 1 ? ' was' : ' were')
        + ' added after the replacement pass was bought. Approve registering '
        + (unapproved.length === 1 ? 'it' : 'them') + ' on the replacement pass. Your current pass at ' + saved + ' stays active.',
    };
    renderPassAlert();
    return;
  }
  // A registration the relay accepted but whose reply was lost is replayed first: the relay
  // records the same destination again without taking another slot.
  renewalState.slotsShort = remainingSlots !== undefined && remainingSlots < destinationCount(remainingServers);
  if (remainingServers.length > 0) {
    const nextMachine = remainingServers[0];
    renewalState = {
      ...renewalState,
      step: 'recording',
      invoice: undefined,
      recordingMachine: nextMachine,
      message: 'Replacement pass is active. Registering ' + nextMachine + ' (' + recorded.size + '/' + affected.length
        + ')… Your current pass at ' + saved + ' stays active until all servers are registered.',
    };
    sendRenewal('record', {machine: nextMachine});
    return;
  }
  renewalState = {
    ...renewalState,
    step: 'activating',
    invoice: undefined,
    message: 'All saved servers are registered on the replacement pass. Switching active pass…',
  };
  sendRenewal('activate');
}
function handleRenewalReply(value) {
  clearTimeout(renewalTimer);
  const saved = renderedReport?.provider_configuration?.paid_relay;
  const op = renewalState.op;
  let {status, terms, invoice, remaining} = value;
  const allowedByOp = {
    status: ['none', 'pending', 'active', 'expired', 'revoked', 'unavailable'],
    buy: ['pending', 'active', 'expired', 'revoked', 'unavailable'],
    record: ['recorded', 'refused', 'unavailable'],
    approve: ['approved', 'unavailable'],
    activate: ['activated', 'unavailable'],
    cancel_renewal: ['cancelled', 'unavailable'],
    discard_renewal: ['discarded', 'unavailable'],
  };
  if (!(allowedByOp[op] ?? []).includes(status)) {
    status = 'unavailable';
    invoice = undefined;
  }
  const operatorMismatch = projectRenewal(renewalState.url) && ['none', 'pending'].includes(status) && terms?.operator !== publisherRelay.operator;
  if (operatorMismatch) {
    status = 'unavailable';
    invoice = undefined;
  }
  const {tries = 0, paying} = renewalState;
  renewalState = {...renewalState, id: null, busy: false, status, terms: terms ?? renewalState.terms, tries: 0,
    paying: paymentOpen(paying, status, value.reason)};
  // A lost answer leaves the payment as open as the answer before it.
  const reason = value.reason ?? (paying && value.status === 'unavailable' && ['status', 'buy'].includes(op) ? 'payment-unavailable' : undefined);
  if (op === 'activate' && status === 'activated') {
    finishRenewal();
    return;
  }
  // A cutover or cancel may have committed with its reply lost: the vault's report decides.
  if (status === 'unavailable' && RENEWAL_ENDS.includes(op) && reconcileRenewal()) return;
  if (op === 'approve' && status === 'approved') {
    for (const name of renewalState.pendingApproval ?? []) (renewalState.approved ??= []).push(name);
    continueRenewalRegistration(undefined);
    return;
  }
  if (['cancelled', 'discarded'].includes(status)) {
    endRenewal(op, saved);
    return;
  }
  if (op === 'record' && status === 'recorded') {
    renewalState.recorded ??= new Set();
    if (renewalState.recordingMachine) renewalState.recorded.add(renewalState.recordingMachine);
    continueRenewalRegistration(undefined);
    return;
  }
  const affected = affectedPaidServers(saved);
  const needed = renderedReport?.provider_configuration?.paid_relay_destinations ?? destinationCount(affected);
  if (status === 'none' && terms.max_destinations < needed) {
    renewalState = {
      ...renewalState,
      step: 'retry',
      invoice: undefined,
      message: 'This replacement pass has ' + terms.max_destinations + ' destination slots, which is not enough for '
        + needed + ' saved server addresses. Your current pass at ' + saved + ' ' + savedPassKept() + '.',
    };
  } else if (status === 'none') {
    renewalState = {
      ...renewalState,
      step: 'quote',
      invoice: undefined,
      approved: affected,
      disclosure: renewalDisclosure(renewalState.url, terms, affected),
      message: terms.operator + ' offers a replacement pass: ' + terms.price_sat + ' sats for '
        + formatPassDuration(terms.length_secs) + ', up to ' + terms.max_destinations
        + ' destinations. Your current pass at ' + saved + ' stays active until the replacement pass is paid and servers are registered on it.',
    };
  } else if (renewalState.staged && ['expired', 'revoked'].includes(status)) {
    renewalState = {
      ...renewalState,
      step: 'retry',
      invoice: undefined,
      // A relay reports expiry 0 for an invoice its node closed without a payment.
      message: status === 'expired' && value.expires === 0
        ? 'The replacement invoice expired unpaid, so nothing was paid for it. Cancel renewal and start again. Your current pass at ' + saved + ' ' + savedPassKept() + '.'
        : 'The relay reports the replacement pass ' + status + '. Cancel renewal and start again. Your current pass at ' + saved + ' ' + savedPassKept() + '.',
    };
  } else if (status === 'pending') {
    // Without an invoice, it is past its expiry on this device. Only the relay can end it.
    renewalState = {
      ...renewalState,
      staged: true,
      step: 'pending',
      invoice,
      message: !invoice
        ? 'The replacement invoice is past its expiry on this device, but the relay has not closed it. Do not pay it now. If you already paid, the payment may still be settling. The renewal stays saved and keeps checking the relay. Your current pass at ' + saved + ' stays active.'
        : 'Pay the replacement pass invoice (' + terms.price_sat + ' sats to ' + terms.operator
        + '). Your current pass at ' + saved + ' stays active until payment settles and servers are registered.'
        + ' Once the invoice is issued, the renewal stays saved until the relay reports it paid or expired unpaid.',
    };
    renewalTimer = setTimeout(() => sendRenewal('status'), 4000);
  } else if (status === 'refused' && renewalUnfit()) {
    renewalState = {
      ...renewalState,
      step: 'retry',
      invoice: undefined,
      message: 'The replacement pass is paid but full: it has no free destination slot for the current address of '
        + renewalUnfit() + ', and the relay never frees a slot. Your current pass at ' + saved + ' ' + savedPassKept()
        + '. You can leave it that way, or discard this replacement and renew again. Discarding gives up what you paid for the replacement.',
    };
  } else if (status === 'active') {
    renewalState.staged = true;
    continueRenewalRegistration(remaining);
    return;
  } else if (['status', 'buy'].includes(op) && passNeedsMoment(reason) && tries < PASS_RETRY_MS.length) {
    renewalState = {
      ...renewalState,
      step: 'checking',
      invoice: undefined,
      tries: tries + 1,
      message: 'The relay needs a moment for the replacement pass. Checking again… If you already paid, do not pay again. Your current pass at ' + saved + ' ' + savedPassKept() + '.',
    };
    renewalTimer = setTimeout(() => sendRenewal('status'), PASS_RETRY_MS[tries]);
  } else {
    renewalState = {
      ...renewalState,
      step: 'retry',
      invoice: undefined,
      message: operatorMismatch
        ? 'This relay reported a different operator from the one in this build. Your current pass at ' + saved + ' ' + savedPassKept() + '.'
        : op === 'record' && renewalState.slotsShort
          ? 'The relay did not register ' + renewalState.recordingMachine + '. The replacement pass may have too few destination slots left for the saved servers. Your current pass at ' + saved + ' ' + savedPassKept() + '.'
          : (Object.hasOwn(PASS_REASONS, reason ?? '') ? PASS_REASONS[reason] : 'The replacement relay step did not complete (' + status + ').')
            + ' Your current pass at ' + saved + ' ' + savedPassKept() + '. Retry'
            + (renewalCancellable() ? ' or cancel renewal.' : '. Cancel is available once the relay reports the replacement invoice expired unpaid.'),
    };
  }
  renderPassAlert();
}
// A read-only check of the saved pass, so its renewal alert shows whatever the order review is set
// to and however a handover goes. A check the order review has in flight for it also counts.
function refreshSavedPass(force = false) {
  const saved = renderedReport?.provider_configuration?.paid_relay;
  if (!worker || document.hidden || !saved) return;
  if (passState.busy && passState.url === saved) return;
  const now = Date.now();
  if (savedPass.id && now - savedPass.sent < 18000) return;
  if (!force && savedPass.url === saved && now - (savedPass.checkedAt ?? 0) < SAVED_PASS_RECHECK_MS
    && !(savedPass.expires * 1000 <= now && savedPass.checkedAt < savedPass.expires * 1000)) return;
  const id = ++passSequence;
  savedPass = {...(savedPass.url === saved ? savedPass : {}), url: saved, id, sent: now};
  worker.postMessage({relay_pass: {id, request: {url: saved, op: 'status'}}});
}
// Check the saved pass again when its renewal warning starts and when it expires.
function scheduleSavedPassCheck(expires) {
  if (!Number.isFinite(expires)) return;
  const now = Date.now();
  const at = [expires - PASS_EXPIRY_WARN_SECS, expires].map(secs => secs * 1000 + 1000).find(ms => ms > now);
  if (at === undefined || at - now > 0x7fffffff || at === savedPassCheckAt) return;
  savedPassCheckAt = at;
  setTimeout(() => {
    if (savedPassCheckAt !== at) return;
    savedPassCheckAt = undefined;
    const saved = renderedReport?.provider_configuration?.paid_relay;
    if (paidPass() && passUrl() === saved && !passState.busy) sendPass('status');
    else refreshSavedPass(true);
    renderPassAlert();
    rental.draw();
  }, at - now);
}
function receiveSavedPass(value) {
  let {status} = value;
  if (!['none', 'pending', 'active', 'expired', 'revoked'].includes(status)) status = 'unavailable';
  const known = status === 'unavailable' ? savedPass : {};
  savedPass = {...known, url: savedPass.url, id: null, checkedAt: Date.now(), status: known.status ?? status,
    expires: value.expires ?? known.expires, remaining: value.remaining ?? known.remaining};
  if (status === 'active' && !(value.remaining > 0)) Object.assign(savedPass, {status: 'blocked', reason: 'full'});
  else if (status === 'expired' || status === 'revoked') Object.assign(savedPass, {status: 'blocked', reason: status});
  if (status === 'active') scheduleSavedPassCheck(value.expires);
}
// A relay that is registering a handed-off server, or has not yet reported capacity since, takes no order.
function approvalHeld() {
  const purchase = renderedReport?.procurement;
  const relay = purchase?.phase === 'terms_changed' ? purchase.relay : passUrl();
  return Boolean(relay) && (pendingHandover?.relay === relay || paidPass() && capacityHold === relay);
}
// What an order waits for: the relay pass whose invoice is asked for or on the screen, or a check of the
// relay that is under way or about to start. A locked page has no order to hold.
function relayWait() {
  if (passOffer) return 'Checking the server…';
  if (renderedReport?.state !== 'unlocked' || !paidPass() || !passUrl() || hasRelayCoverage()) return '';
  const current = passState.url === passUrl();
  if (relayRecheck || (current && (passState.status === 'checking' || (passState.busy && passState.op === 'status' && passState.status !== 'pending')))) return 'Checking the relay…';
  if (current && passState.busy && passState.op === 'buy') return 'Waiting for the relay invoice…';
  return current && passState.status === 'pending' ? 'Pay for the relay pass first' : '';
}
// What the relay adds to a server's price.
function relayCost() {
  // The route and the room are those of the order: the saved paid relay's address means its pass, also under "My relay".
  const saved = renderedReport?.provider_configuration?.paid_relay;
  const {status, terms, url} = passState;
  const current = url === passUrl();
  let relay = '. Whether it needs a new relay pass is not known yet.';
  if (!paidPass() && passUrl() !== saved) relay = '.';
  else if (approvalHeld()) { /* The server before this one may take the last place. */ }
  else if (hasRelayCoverage(saved)) relay = '. Your relay pass is paid and has room for this server, so no new pass is needed.';
  else if (current && ['none', 'pending'].includes(status)) relay = `, plus ${wholeSats(terms.price_sat)} sats for ${formatPassDuration(terms.length_secs)} of relay access. You pay them separately.`;
  else if (current && status === 'blocked') relay = ', plus a relay pass.';
  return relay;
}
function showFirstCost() {
  if (!firstCost) return;
  const charge = providerDisplayedSelection?.charge;
  if (!charge) return;
  firstCost.textContent = `${shortMoney(charge.amount, charge.currency)} ${readableInterval(charge.interval_amount, charge.interval_type)} for the server${relayCost()}`;
}
// The relay sells a pass and none covers this server yet.
const passFirst = () => paidPass() && passForSale();
function showApprovalHold() {
  showFirstCost();
  const held = approvalHeld();
  const wait = relayWait();
  const terms = renderedReport?.procurement?.phase === 'terms_changed';
  $('pass-hold').hidden = !held;
  $('provider-order').disabled = orderBlocked || held || Boolean(wait);
  $('provider-order').textContent = ordering?.action === 'approve' ? (terms ? 'Saving your approval…' : 'Placing your order…')
    : wait || (!$('provider-order').disabled && passFirst() ? 'Buy the relay pass first' : terms ? 'Approve the new terms' : 'Order server');
  rental?.holdChanged();
}
function clearPass() {
  clearTimeout(passTimer);
  passOffer = undefined;
  passSequence++;
  passState = {};
  $('pass-wallet').hidden = true;
  $('pass-wallet').removeAttribute('href');
  $('pass-text').textContent = '';
  $('pass-buy').hidden = $('pass-retry').hidden = true;
}
const passPaymentCheck = 'Checking whether the relay has your payment…';
// A read-only status check may run during a handover: the order hold stays until registration
// and a fresh capacity check succeed.
const PASS_RETRY_MS = [2000, 5000];
// Why a relay that answered offers nothing now.
const PASS_REASONS = {
  'sales-off': 'This relay is not selling passes. Check again later or choose another relay.',
  'sales-paused': 'This relay has paused sales for now. Check again later or choose another relay.',
  'purchase-limit': 'This relay got too many requests for new passes from your network. No payment was asked for. Wait a few minutes and check again.',
  'payment-check-in-progress': 'The relay is still preparing an invoice for this pass. Check again in a moment.',
  'invoice-unconfirmed': 'The relay could not confirm an invoice, so there is nothing to pay yet. Check again in a moment.',
  'payment-unavailable': 'The relay cannot check the payment right now. If you already paid, do not pay again. Check again in a moment.',
};
// The relay answered, but needs a moment more. No answer at all counts only for a status check.
const passNeedsMoment = reason => ['payment-check-in-progress', 'payment-unavailable'].includes(reason);
// Whether a payment may have been made that the relay has not settled. Only an answer about the pass ends that.
const paymentOpen = (before, status, reason) => status === 'pending' || status === 'unavailable' && Boolean(before || reason === 'payment-unavailable');
function sendPass(op, extra = {}, tries = 0) {
  const url = passUrl();
  if (!worker || document.hidden || !paidPass() || !url || (op !== 'status' && pendingHandover?.relay === url)) return;
  clearTimeout(passTimer);
  const id = ++passSequence;
  passState = {...passState, op, url, id, busy: true, tries};
  $('pass-buy').disabled = true;
  $('pass-retry').hidden = true;
  worker.postMessage({relay_pass: {id, request: {url, op, ...extra}}});
  passTimer = setTimeout(() => receivePass(id, {status: 'unavailable'}), 18000);
  showApprovalHold();
}
const passQuote = terms => terms.operator + ' offers ' + terms.price_sat.toLocaleString('en-US') + ' sats for ' + formatPassDuration(terms.length_secs)
  + ', up to ' + terms.max_destinations + ' hosts. This is separate from server rent.';
// A question to the relay about a server of the second provider. Without an answer it says so.
function askRelay(request) {
  const id = ++passSequence;
  return new Promise(resolve => {
    const timer = setTimeout(() => receivePass(id, {status: 'unavailable'}), 18000);
    relayAsked.set(id, value => { clearTimeout(timer); resolve(value); });
    worker.postMessage({relay_pass: {id, request}});
  });
}
async function recordRental(url, machine) {
  const value = await askRelay({url, op: 'record', machine});
  if (value.status !== 'recorded') return value;
  // It took a place: the next order waits until the relay has counted again.
  capacityHold = url;
  if (passUrl() === url) sendPass('status');
  return value;
}
function receivePass(id, value) {
  const asked = relayAsked.get(id);
  if (asked) {
    relayAsked.delete(id);
    asked(value);
    return;
  }
  if (id === pendingHandover?.id) {
    clearTimeout(handoverTimer);
    const {machine, relay, earlier} = pendingHandover;
    if (value.status === 'recorded') {
      pendingHandover = undefined;
      recordedHandovers.add(machine);
      capacityHold = relay;
      $('pass-progress').textContent = earlier ? `The relay recorded ${machine}.` : 'The relay recorded this server. You can start setup.';
      $('pass-handover-retry').hidden = true;
      recordHandover(renderedReport?.procurement);
      if (!pendingHandover && passUrl() === relay) sendPass('status');
    } else {
      pendingHandover.id = null;
      $('pass-progress').textContent = `Waiting for relay access${earlier ? ` for ${machine}` : ''}. A private or excluded address cannot be reached.`;
      $('pass-handover-retry').hidden = false;
      $('pass-handover-retry').disabled = false;
      pendingHandover.waits = true;
      handoverTimer = setTimeout(retryHandover, 10000);
    }
    renderDeliverySummary();
    showApprovalHold();
    return;
  }
  if (renewalState.active && id === renewalState.id) {
    handleRenewalReply(value);
    return;
  }
  if (id === savedPass.id) {
    receiveSavedPass(value);
    renderPassAlert();
    return;
  }
  if (id !== passState.id || passUrl() !== passState.url || !paidPass()) return;
  clearTimeout(passTimer);
  let {status, terms, invoice} = value;
  // An invoice past its expiry on this device is not offered again.
  if (status === 'pending' && !invoice) status = 'unavailable';
  const allowedForOp = passState.op === 'buy'
    ? ['pending', 'active', 'expired', 'revoked', 'unavailable']
    : ['none', 'pending', 'active', 'expired', 'revoked', 'unavailable'];
  if (!allowedForOp.includes(status)) {
    status = 'unavailable';
    invoice = undefined;
  }
  const operatorMismatch = projectPass() && ['none', 'pending'].includes(status) && terms?.operator !== publisherRelay.operator;
  if (operatorMismatch) {
    status = 'unavailable';
    invoice = undefined;
  }
  // Only a validated status reply from the held relay itself reports its capacity.
  if (passState.op === 'status' && status !== 'unavailable' && capacityHold === passState.url) capacityHold = undefined;
  // The saved pass keeps its own status: a handover retry clears only the order review's.
  if (passState.url === renderedReport?.provider_configuration?.paid_relay) {
    if (savedPass.url !== passState.url) savedPass = {url: passState.url};
    receiveSavedPass({...value, status});
  }
  const {paying, tries} = passState;
  passState = {...passState, id: null, busy: false, status, terms, remaining: value.remaining, expires: value.expires, reason: undefined,
    paying: paymentOpen(paying, status, value.reason)};
  const output = $('pass-text');
  $('pass-buy').hidden = status !== 'none';
  $('pass-buy').disabled = status !== 'none';
  $('pass-retry').hidden = status !== 'unavailable';
  $('pass-wallet').hidden = !invoice;
  $('pass-wallet').removeAttribute('href');
  if (status === 'none' || status === 'pending') {
    output.textContent = passQuote(terms);
    if (invoice) {
      $('pass-wallet').href = 'lightning:' + invoice;
      output.textContent += ' Waiting for your Lightning payment.';
      passTimer = setTimeout(() => sendPass('status'), 4000);
    }
  } else if (status === 'active' && value.remaining > 0) {
    const until = formatPassTime(value.expires);
    const expiringSoon = value.expires - Date.now() / 1000 < PASS_EXPIRY_WARN_SECS;
    output.textContent = (paying ? 'Payment received. ' : '') + 'Your relay pass is paid and active until ' + until + '. ' + value.remaining + ' destinations left.'
      + (expiringSoon ? ' Expiring soon — renew pass before servers lose relay access.' : '');
  } else if (status === 'unavailable') {
    if (operatorMismatch) {
      output.textContent = 'This relay reported a different operator from the one in this build. Check again before paying.';
    } else if (value.status === 'pending') {
      output.textContent = 'The payment link expired on this device, but the relay has not closed it. A payment may still be settling. Check again before paying.';
    } else if (value.status === 'unavailable' && (passNeedsMoment(value.reason) || passState.op === 'status' && !value.reason) && tries < PASS_RETRY_MS.length) {
      // One unanswered check says little: only the last one may call the relay offline.
      passState.status = 'checking';
      output.textContent = paying ? passPaymentCheck : 'Still waiting for the relay to answer. Checking again…';
      passTimer = setTimeout(() => sendPass('status', {}, tries + 1), PASS_RETRY_MS[tries]);
    } else if (Object.hasOwn(PASS_REASONS, value.reason ?? '')) {
      output.textContent = PASS_REASONS[value.reason];
    } else if (paying && passState.op === 'status' && !value.reason) {
      output.textContent = 'The relay did not answer, so this page cannot tell yet whether your payment arrived. Do not pay again. Check again in a moment.';
    } else if (projectPass() && passState.op === 'status' && !value.reason) {
      output.textContent = 'The project relay gave no usable answer. It may be offline. Check again or choose your own relay.';
    } else {
      output.textContent = 'The relay did not confirm this step. Check its address and retry before paying again.';
    }
  } else {
    passState.status = 'blocked';
    passState.reason = status === 'active' ? 'full' : status;
    if (passState.reason === 'full') {
      output.textContent = 'This pass is full (0 destinations left, active until ' + formatPassTime(value.expires) + '). Renew pass to add more servers.';
    } else if (passState.reason === 'expired') {
      const until = formatPassTime(value.expires);
      output.textContent = (until ? 'This pass expired on ' + until + '.' : 'This pass is expired.') + ' Do not pay an old invoice. Renew pass to restore relay access.';
    } else {
      output.textContent = 'This pass is full, expired or revoked. Do not pay an old invoice.';
    }
  }
  showApprovalHold();
  renderPassAlert();
}
function hasRelayCoverage(savedRelay) {
  if (passMode() === 'manual' && passUrl() !== savedRelay) return true;
  if (passMode() === 'publisher' && !projectPass()) return false;
  return passState.url === passUrl() && passState.status === 'active'
    && !passState.busy && passState.expires * 1000 > Date.now();
}
function retryHandover() {
  if (pendingHandover) pendingHandover.waits = false;
  recordHandover(renderedReport?.procurement);
}
function recordHandover(purchase) {
  // A new report does not cut the wait after a refusal short.
  if (!worker || document.hidden || !purchase || pendingHandover?.id || pendingHandover?.waits) return;
  const current = purchase.phase === 'handed_off' && purchase.target?.profile === 'paid-v2' && purchase.relay ? [purchase] : [];
  // A cutover registered this server on the active pass at its current address, durably.
  if (current[0]?.relay_recorded === true) recordedHandovers.add(purchase.machine);
  // An order through another relay does not end an earlier server's registration.
  const waiting = [...current, ...(purchase.earlier_handovers ?? [])].filter(item => !recordedHandovers.has(item.machine));
  clearTimeout(handoverTimer);
  if (!waiting.length) {
    pendingHandover = undefined;
    $('pass-handover-retry').hidden = true;
    return;
  }
  // After one that failed comes the next, so it holds back no other.
  const next = waiting[(waiting.findIndex(item => item.machine === pendingHandover?.machine) + 1) % waiting.length];
  const {machine, relay} = next;
  const id = ++passSequence;
  pendingHandover = {id, machine, relay, earlier: next !== purchase};
  if (passState.url === relay) clearPass();
  $('pass-progress').textContent = pendingHandover.earlier ? `Recording the address of ${machine} with the relay…` : 'Recording the provider address with the relay…';
  $('pass-handover-retry').hidden = true;
  worker.postMessage({relay_pass: {id, request: {url: relay, op: 'record', machine}}});
  handoverTimer = setTimeout(() => receivePass(id, {status: 'unavailable'}), 18000);
  renderDeliverySummary();
  showApprovalHold();
}
function showPass(quotePublisher = true) {
  $('pass-box').hidden = !paidPass();
  $('pass-missing').hidden = passMode() !== 'publisher' || projectPass();
  $('provider-relay-field').hidden = $('provider-relay').readOnly = projectPass();
  $('provider-relay-guidance').hidden = passMode() !== 'manual';
  // What is paid for, and to whom, before its price. The fold below holds the full disclosure (TRU-A2).
  const relay = projectPass() ? 'a relay run by ' + publisherRelay.operator
    : passMode() === 'manual' ? 'your relay' : passMode() === 'direct' ? 'the relay you choose' : 'a relay';
  $('relay-what').textContent = 'This page cannot reach a server by itself, so ' + relay + ' passes the connection on. It is encrypted: '
    + 'the relay sees which key reaches which servers, when and how much, but not what you send.'
    + (paidPass() ? ' Best effort, no uptime guarantee.' : '');
  showApprovalHold();
  if (paidPass()) {
    const operator = projectPass() ? publisherRelay.operator + ' at ' : 'Relay operator at ';
    const locatorNotice = projectPass()
      ? ' This build includes this address. It provides no signed continuity or withdrawal. If the relay moves and its old domain stops serving it, older builds lose access to the project relay until replaced.'
      : '';
    $('pass-operator').textContent = operator + passUrl() + ' sees which key reaches which servers and when. Best effort only. No uptime or permanence guarantee.' + locatorNotice;
    if ((!projectPass() || quotePublisher) && !passState.busy && passUrl() && !passState.status) sendPass('status');
  }
  renderPassAlert();
}
// A paid relay signs its address in the standard form of a URL, so a typed one takes that form, in
// sight, before anything uses it. What is no such address stays as typed, and the vault refuses it.
function showTypedRelay() {
  if (passMode() === 'direct') {
    const typed = $('provider-relay').value;
    let shown = typed;
    try {
      if (/^\s*wss:\/\/[^\s\/\\?#@]+\/?\s*$/i.test(typed)) shown = 'wss://' + new URL(typed.trim()).host + '/';
    } catch { /* The field keeps the text. */ }
    if (shown !== typed) {
      // A check of the text as it was typed ends here.
      clearPass();
      $('provider-relay').value = shown;
    }
  }
  showPass();
}
// A new unlock, or a replaced worker, starts again from the saved route and drops relay work in flight.
function resetRelaySession() {
  clearPass();
  clearTimeout(handoverTimer);
  clearTimeout(renewalTimer);
  pendingHandover = undefined;
  capacityHold = undefined;
  recordedHandovers = new Set();
  relayDraft = undefined;
  renewalState = {};
  savedPass = {};
  savedPassCheckAt = undefined;
  relayRouteSet = false;
  projectChosen = false;
  $('pass-progress').textContent = $('pass-operator').textContent = '';
  $('pass-handover-retry').hidden = true;
  $('pass-alert').hidden = true;
  $('pass-renewal').hidden = true;
  $('pass-mode').value = deploymentUsesRelayKey || (deploymentRelay && !publisherRelay) ? 'manual' : 'publisher';
  $('pass-hold').hidden = true;
}
$('pass-mode').addEventListener('change', () => {
  relayRouteSet = true;
  projectChosen = passMode() === 'publisher';
  clearPass();
  if (passMode() !== 'publisher') el('m2-purchase-technical').open = true;
  showTypedRelay();
});
$('provider-relay').addEventListener('input', () => { clearPass(); showApprovalHold(); });
$('provider-relay').addEventListener('change', showTypedRelay);
const passForSale = () => passState.status === 'none' && !passState.busy && passState.url === passUrl();
const buyPass = () => sendPass('buy', {terms: passState.terms, route: projectPass() ? 'publisher' : 'direct'});
const noServerForPass = 'No relay pass was bought. Go back and choose a server first.';
// A pass is of no use without its server. Before a new order's pass is sold, the server's offer is
// read again, as Continue does, and the pass is bought only if both offers stay as they were shown.
$('pass-buy').addEventListener('click', () => {
  if (!passForSale() || passOffer) return;
  if (rental?.reviewing()) return buyRentalPass();
  const phase = renderedReport?.procurement?.phase;
  if (phase && phase !== 'handed_off') return buyPass();
  const shown = providerDisplayedSelection;
  if (!shown || providerSelectionDirty) {
    $('pass-text').textContent = noServerForPass;
    return;
  }
  quoteRequest = ++orderRequests;
  passOffer = {request: quoteRequest, review: providerReviewToken, terms: JSON.stringify(passState.terms)};
  $('pass-buy').disabled = true;
  showApprovalHold();
  $('pass-text').textContent = 'Checking that this server is still for sale…';
  setTimeout(passOfferExpired, ORDER_LIMIT_MS, quoteRequest);
  providerRequest({action: 'select', request: quoteRequest,
    choice: {offer_id: shown.offer.id, image_id: shown.image.id, resources: shown.resources ?? null}});
});
// The same for a server of the second provider.
async function buyRentalPass() {
  const terms = JSON.stringify(passState.terms), offer = passOffer = {};
  $('pass-buy').disabled = true;
  showApprovalHold();
  $('pass-text').textContent = 'Checking that this server is still for sale…';
  const same = await rental.stillForSale();
  if (passOffer !== offer) return;
  passOffer = undefined;
  showApprovalHold();
  if (!passForSale() || !rental.reviewing()) return;
  if (same && JSON.stringify(passState.terms) === terms) return buyPass();
  $('pass-buy').disabled = false;
  $('pass-text').textContent = 'The server or the relay pass changed, or the provider did not answer. Check both again. No relay pass was bought. ' + passQuote(passState.terms);
}
// Before that, the order button only leads to the pass: nothing is sent, ticked or asked. The focus goes to
// the text above the button, so that a held Enter cannot ask for an invoice.
function leadToPass() {
  if (!passFirst()) return false;
  $('pass-buy').scrollIntoView({block: 'center'});
  $('pass-text').focus({preventScroll: true});
  return true;
}
$('provider-order').addEventListener('click', event => { if (leadToPass()) event.preventDefault(); });
// The answer to that read comes after its report, which alone shows that the offer was read.
function passOfferAnswered(id) {
  if (id !== passOffer?.request) return;
  const {review, terms, read} = passOffer;
  passOffer = undefined;
  showApprovalHold();
  if (!passForSale()) return;
  if (read && !providerSelectionDirty && providerReviewToken === review && JSON.stringify(passState.terms) === terms) return buyPass();
  $('pass-buy').disabled = false;
  $('pass-text').textContent = !providerDisplayedSelection
    ? 'The provider did not confirm that this server is still for sale. ' + noServerForPass
    : (read ? 'An offer changed. Check the server and the relay pass again.' : 'The provider did not answer. Try again.')
      + ' No relay pass was bought. ' + passQuote(passState.terms);
}
// Without an answer the read ends after a minute, as an order does. That never buys, also when the report was
// already here, and an answer that comes later settles nothing.
function passOfferExpired(id) {
  if (id !== passOffer?.request) return;
  passOffer.read = false;
  passOfferAnswered(id);
}
$('pass-retry').addEventListener('click', () => sendPass('status'));
$('pass-handover-retry').addEventListener('click', () => {
  if (pendingHandover && !pendingHandover.id) retryHandover();
});
$('pass-renew').addEventListener('click', () => startPassRenewal());
$('pass-renewal-approve').addEventListener('change', renderPassAlert);
$('pass-renewal-buy').addEventListener('click', () => {
  if (!renewalState.active || renewalState.busy || !$('pass-renewal-approve').checked) return;
  if (renewalState.step === 'quote' && renewalState.terms) {
    renewalState.staged = true;
    sendRenewal('buy', {terms: renewalState.terms, route: renewalRouteFor(renewalState.url),
      machines: renewalState.approved ?? []});
  } else if (renewalState.step === 'approve' && renewalState.pendingApproval?.length) {
    sendRenewal('approve', {machines: renewalState.pendingApproval});
  }
});
$('pass-renewal-retry').addEventListener('click', () => {
  if (!renewalState.active || renewalState.busy || reconcileRenewal()) return;
  // A fresh status leads back through registration, so a server re-paired since it was recorded
  // is registered at its new address before the next cutover.
  sendRenewal('status');
});
$('pass-renewal-discard').addEventListener('click', () => {
  if (!renewalState.active || renewalState.busy || !renewalUnfit()) return;
  if (renewalState.discardArmed) sendRenewal('discard_renewal');
  else {
    renewalState.discardArmed = true;
    renderPassAlert();
  }
});
$('pass-renewal-cancel').addEventListener('click', () => {
  if (!renewalState.active || renewalState.busy || !renewalCancellable()) return;
  clearTimeout(renewalTimer);
  if (renewalState.staged || renderedReport?.provider_configuration?.pending_paid_relay) {
    sendRenewal('cancel_renewal');
  } else {
    renewalState = {};
    renderPassAlert();
  }
});
// The worker holds back every relay reply while the page is hidden, and drops a request that comes
// before it knows the page is visible, or from an earlier generation. No answer then says nothing
// about the relay: the open requests are dropped here and asked again after the worker's report.
function dropRelayRequests() {
  rental?.drop();
  relayRecheck = true;
  passOffer = undefined;
  clearTimeout(passTimer);
  clearTimeout(handoverTimer);
  clearTimeout(renewalTimer);
  if (passState.busy) passState = {...passState, id: null, busy: false};
  if (savedPass.id) savedPass = {...savedPass, id: null};
  if (pendingHandover) pendingHandover = {...pendingHandover, id: null, waits: false};
  showApprovalHold();
}
function recheckRelay(store) {
  if (!relayRecheck || document.hidden || !worker || store.state !== 'unlocked' || ['suspended', 'reconciling'].includes(store.lifecycle_state)) return;
  relayRecheck = false;
  recordHandover(store.procurement);
  if (paidPass() && passState.url && !passState.busy) {
    if (passState.paying) $('pass-text').textContent = passPaymentCheck;
    passState.status = 'checking';
    sendPass('status');
  }
  showApprovalHold();
  refreshSavedPass(true);
  // The vault's report settles a cutover or cancel, and anything else checks the replacement again.
  if (renewalState.active && renewalState.busy) {
    const committing = RENEWAL_ENDS.includes(renewalState.op);
    renewalState = {...renewalState, id: null, busy: false,
      ...(committing && {step: 'retry', message: 'Checking whether the renewal step finished while this page was hidden…'})};
    if (reconcileRenewal()) return;
    if (committing) { renderPassAlert(); return; }
  }
  if (renewalState.active && !renewalState.busy && renewalState.url && renewalState.step !== 'retry') sendRenewal('status');
}
document.addEventListener('visibilitychange', () => { if (document.hidden) dropRelayRequests(); });

// What an approval covers. An image's download count and other statistics change without its terms:
// the engine compares these fields too (`same_image`).
const IMAGE_TERMS = ['id', 'distribution', 'flavour', 'version', 'release_date', 'cpu_arch', 'default_username', 'encrypted'];
const selectionToken = (scope, selection) => JSON.stringify([scope.vendor, scope.origin, selection.offer, selection.resources ?? null, selection.charge,
  IMAGE_TERMS.map(field => selection.image?.[field] ?? null)]);
const renderProvider = (store, enabled) => {
  const worker = snapshotWorker();
  const purchase = store.procurement ?? {};
  const recorded = store.provider_configuration?.recorded === true;
  const configured = providerConfigured || recorded || Boolean(purchase.phase || purchase.closed || purchase.completed_count);
  enabled = enabled && configured;
  $('provider-catalogue').hidden = !configured;
  $('provider-catalogue').disabled = !enabled;
  const account = store.provider_configuration?.account;
  $('provider-key-status').textContent = recorded
    ? (/^[0-9a-f]{64}$/.test(account ?? '') ? `Provider account public identity: ${account}` : 'Provider account recorded; public identity unavailable.')
    : configured ? 'The first provider action creates and keeps one provider account.' : 'The provider is not configured.';
  const fixed = recorded || Boolean(purchase.phase || purchase.closed);
  $('provider-existing').hidden = true;
  $('provider-existing').inert = true;
  $('provider-existing').open = false;
  $('provider-key').value = '';
  for (const control of $('provider-key-form').elements) control.disabled = true;
  $('provider-key-form').hidden = fixed;
  const entered = store.provider_configuration?.entered === true;
  $('provider-entered-note').hidden = !entered;
  $('provider-account-fixed').hidden = !fixed;
  const deployed = store.provider_configuration?.relay_deployed === true;
  const relayFold = $('provider-relay-fold');
  relayFold.hidden = !deployed;
  if (deployed) relayFold.append($('provider-relay-guidance'));
  else relayFold.after($('provider-relay-guidance'));
  $('provider-relay-guidance').textContent = deployed
    ? 'Registering the machine SSH public key with the provider does not enroll the relay. The deployment relay key is in use. You still need published pins and approvals for the goal, class, access and installation declaration.'
    : 'Registering the machine SSH public key with the provider does not enroll the relay. Before configuration, copy the separate relay public key and ask your relay operator to enroll it. You still need published pins and approvals for the goal, class, access and installation declaration.';
  $('relay-task-guidance').textContent = deployed
    ? 'After enrollment, configure inference, then press Start session for the displayed model and machine. Copy its public keys. Install the SSH line. The deployment relay key is in use.'
    : 'After enrollment, configure inference, then press Start session for the displayed model and machine. Copy its public keys. Install the SSH line and enroll the separate relay public key with the relay operator.';
  $('relay-deployment-status').textContent = deployed ? 'The deployment relay key is in use.' : 'No valid deployment relay key is loaded. The seed-derived relay key requires manual enrollment.';
  if (store.readiness?.checked_at) $('step-machine-status').title = `${new Date(store.readiness.checked_at).toISOString()} UTC`;
  else $('step-machine-status').removeAttribute('title');
  const emailRequired = purchase.phase === 'email_verification';
  $('provider-email').hidden = !emailRequired;
  $('provider-email-wait').hidden = !purchase.email_entered;
  for (const control of $('provider-email-form').elements) control.disabled = !enabled || !emailRequired;
  $('provider-email-check').disabled = !enabled || !emailRequired;
  $('provider-email-reissue').disabled = !enabled || !emailRequired || !purchase.email_entered;
  if (!emailRequired) $('provider-email-address').value = '';
  const completedMachine = purchase.phase === 'handed_off' ? purchase.machine : purchase.latest_completed_machine ?? null;
  if (providerCompletedMachine !== completedMachine) {
    providerCompletedMachine = completedMachine;
    providerCatalogue = null;
    providerSelectionDirty = true;
    $('provider-catalogue-view').replaceChildren();
    $('provider-offer').replaceChildren(new Option('Choose a fetched offer', ''));
    $('provider-image').replaceChildren(new Option('Choose an operating system', ''));
    $('provider-machine').value = '';
    providerMachineTyped = false;
  }
  if ((!purchase.phase || purchase.phase === 'handed_off') && store.state === 'unlocked' &&
      !$('provider-machine').value && !providerMachineTyped) {
    const names = new Set([
      ...(store.setup ?? []).map(setup => setup.entry?.machine),
      ...(store.poc_targets ?? []).map(target => target.machine),
      purchase.machine,
      purchase.latest_completed_machine,
      ...(store.sessions ?? []).flatMap(session => session.bound_set ?? []),
      ...(store.tasks ?? []).map(task => task.machine),
      ...(store.delivery ?? []).map(delivery => delivery.machine),
    ]);
    let number = 1;
    while (names.has(`server-${number}`)) number += 1;
    $('provider-machine').value = `server-${number}`;
  }
  if (!$('provider-origin').value && (store.provider_configuration?.origin ?? purchase.origin)) $('provider-origin').value = store.provider_configuration?.origin ?? purchase.origin;
  providerDisplayedScope = purchase.review_scope
    ?? {origin: purchase.origin ?? null, vendor: 'lnvps'};
  providerDisplayedBilling = purchase.billing ? structuredClone(purchase.billing) : null;
  providerDisplayedSelection = purchase.selection ? structuredClone(purchase.selection) : null;
  const renewal = purchase.phase === 'terms_changed';
  const saved = store.provider_configuration?.paid_relay;
  const reviewToken = purchase.selection ? selectionToken(providerDisplayedScope, purchase.selection) : null;
  if (providerReviewToken !== reviewToken) {
    $('provider-approve-charge').checked = false;
    $('provider-approve-access').checked = false;
    providerReviewToken = reviewToken;
  }
  // A saved paid pass sets the route once per unlock. Later reports keep the route in use.
  if (store.state === 'unlocked' && !relayRouteSet && store.provider_configuration && 'paid_relay' in store.provider_configuration) {
    relayRouteSet = true;
    if (saved) {
      $('pass-mode').value = 'direct';
      $('provider-relay').value = saved;
    }
  }
  if (renewal) {
    if (!relayDraft) {
      relayDraft = {mode: passMode(), url: $('provider-relay').value};
      clearPass();
    }
    // The project route stays only for its own saved pass, chosen in this unlock. A fresh page default is no choice.
    const project = projectChosen && relayDraft.mode === 'publisher' && publisherRelay !== null
      && saved === purchase.relay && purchase.relay === publisherRelay.url;
    $('pass-mode').value = project ? 'publisher' : saved === purchase.relay ? 'direct' : 'manual';
    $('provider-machine').value = purchase.machine;
    $('provider-relay').value = purchase.relay;
  } else if (relayDraft) {
    $('pass-mode').value = relayDraft.mode;
    $('provider-relay').value = relayDraft.url;
    relayDraft = undefined;
    clearPass();
  }
  $('pass-mode').disabled = renewal || (deployed && !saved);
  if (store.provider_catalogue) {
    const previousOffer = $('provider-offer').value;
    const previousSize = $('provider-offer').selectedOptions[0]?.dataset.resources;
    const previousImage = $('provider-image').value;
    providerCatalogue = store.provider_catalogue;
    const catalogue = $('provider-catalogue-view'); catalogue.replaceChildren();
    const offerSelect = $('provider-offer'); offerSelect.replaceChildren(new Option('Choose a fetched offer', ''));
    const unavailable = $('provider-no-sizes'); unavailable.replaceChildren();
    // Offers paid for a year at once come after those paid by the month.
    const monthly = [], yearly = [];
    for (const [kind, offers] of [['fixed', providerCatalogue.offers.templates], ['custom', providerCatalogue.offers.custom_template ?? []]]) {
      for (const offer of offers) {
        const terms = offer.cost_plan ?? offer;
        const hourly = terms.interval_type === 'hour';
        const label = `${kind === 'fixed' ? `${offer.name}, ${offer.region?.name}: ${readableCpus(offer.cpu)}, ${readableSize(offer.memory)} memory, ${readableSize(offer.disk_size)} disk, ${readableMoney(terms.amount, terms.currency)}` : `Custom size, ${offer.region?.name}: choose resources and request a price,`} ${readableInterval(terms.interval_amount, terms.interval_type)}${hourly ? ' — unsupported credit-only hourly plan' : ''}`;
        paragraph(catalogue, label);
        const region = offer.region?.name ? ` · ${offer.region.name}` : '';
        const specs = (cpu, memory, disk) => `${readableCpus(cpu)} · ${readableSize(memory)} RAM · ${readableSize(disk)} disk`;
        if (kind === 'fixed' || hourly) {
          const option = new Option(label, `${kind}:${offer.id}`); option.disabled = hourly;
          option.dataset.title = offer.name + region;
          if (!hourly) {
            option.dataset.price = `${shortMoney(terms.amount, terms.currency)} ${shortInterval(terms.interval_amount, terms.interval_type)}`;
            option.dataset.meta = specs(offer.cpu, offer.memory, offer.disk_size);
          }
          (terms.interval_type === 'year' ? yearly : monthly).push(option);
        } else {
          const sizes = readySizes(offer);
          if (!sizes.length) paragraph(unavailable, `${offer.name}${region} has no size that can run the Standard AI Bundle.`);
          for (const [index, {name, resources}] of sizes.entries()) {
            const title = sizeTitle(offer, name);
            const meta = specs(resources.cpu, resources.memory, resources.disk) + ' · Price in the next step';
            const option = new Option(`${title}: ${meta}`, `custom:${offer.id}${index ? ':' + index : ''}`);
            option.dataset.title = title;
            option.dataset.meta = meta;
            option.dataset.resources = JSON.stringify(resources);
            (terms.interval_type === 'year' ? yearly : monthly).push(option);
          }
        }
        if (kind === 'custom') { readableFacts(catalogue, offer); rawDetails(catalogue, offer); }
      }
    }
    offerSelect.append(...monthly, ...yearly);
    if (!catalogue.firstChild) {
      paragraph(unavailable, 'The server provider has no sizes for sale right now. Press “Load server offers” to look again.');
    }
    const images = $('provider-image'); images.replaceChildren(new Option('Choose an operating system', ''));
    for (const image of providerCatalogue.images) {
      const user = !Object.hasOwn(image, 'default_username') && image.distribution === 'archlinux' ? 'arch' : image.default_username;
      // Only the systems the bundle recipes cover are offered; any other has no automatic tool install.
      const recipe = ['debian', 'ubuntu', 'archlinux'].includes(image.distribution);
      const unsupported = image.encrypted !== false || typeof user !== 'string' || !/^[a-z_][a-z0-9_-]{0,31}$/.test(user) || user !== user.trim();
      const label = `${systemName(image)}${!recipe ? ' — unsupported (no automatic tool install for this system)' : unsupported ? ' — unsupported (requires a supported unencrypted image without console unlock)' : ''}`;
      const option = new Option(label, String(image.id)); option.disabled = !recipe || unsupported; images.add(option);
    }
    offerSelect.value = previousOffer;
    if (offerSelect.selectedOptions[0]?.dataset.resources !== previousSize) offerSelect.value = '';
    $('provider-size-choice').hidden = ![...offerSelect.options].some(option => option.value && !option.disabled);
    if ($('provider-size-choice').hidden) $('provider-size-missing').textContent = '';
    images.value = previousImage;
    // Without a choice: the system of the saved review, or else the one Ubuntu 26.04, on which a whole rented
    // setup was completed. One that cannot be ordered now leaves the choice open.
    if (!previousImage) {
      const usable = image => [...images.options].some(option => option.value === String(image.id) && !option.disabled);
      const saved = purchase.selection?.image;
      const fits = (saved ? [saved] : providerCatalogue.images.filter(image => image.distribution === 'ubuntu' && image.version === '26.04')).filter(usable);
      if (fits.length === 1) images.value = String(fits[0].id);
    }
    providerSelectionDirty = true; $('provider-approve-charge').checked = false;
  }
  $('provider-selection-form').hidden = !providerCatalogue;
  el('m10-provider-missing').hidden = !defaultsMissing || configured || Boolean(providerCatalogue);
  updateProviderResources();
  if (store.provider_selection_reviewed || renewal) providerSelectionDirty = false;
  if (passOffer && store.provider_selection_reviewed === passOffer.request) passOffer.read = true;
  const selection = $('provider-selection-view'); selection.replaceChildren();
  firstCost = undefined;
  if (purchase.selection) {
    const selected = purchase.selection;
    const resources = selected.resources ?? selected.offer;
    const summary = document.createElement('dl');
    for (const [label, text] of [
      ['Server', `${selected.resources ? sizeTitle(selected.offer, readySizes(selected.offer).find(size => sameResources(size.resources, resources))?.name ?? 'Custom size') : `${selected.offer.name} · ${selected.offer.region?.name ?? 'Region unavailable'}`} · ${systemName(selected.image)}`],
      ['Specs', `${readableCpus(resources.cpu)} · ${readableSize(resources.memory)} memory · ${readableSize(resources.disk_size ?? resources.disk)} disk`],
      ['Price', ''],
    ]) {
      const term = document.createElement('dt'); term.textContent = label;
      const value = document.createElement('dd'); value.textContent = text;
      summary.append(term, value);
    }
    firstCost = summary.lastChild;
    showFirstCost();
    selection.append(summary);
    paragraph(selection, 'The provider may add tax and a processing fee. Its invoice shows the total before you pay.').className = 'hint';
    const details = detailFold(selection, 'Offer details', ['purchase-offer', purchase.machine ?? null]);
    paragraph(details, `Provider origin: ${providerDisplayedScope.origin}`);
    paragraph(details, `The provider's name for this offer: ${selected.offer.name}`);
    rawDetails(details, selected, ['purchase', purchase.origin, purchase.account ?? null]);
  }
  const progress = $('provider-progress'); progress.replaceChildren();
  refreshProviderInvoice = undefined;
  if (purchase.closed) {
    paragraph(progress, purchase.closed.startsWith('Stopped:') ? purchase.closed : 'The provider no longer has the earlier machine or its payment records, and this purchase recorded no payment. You can approve a new purchase. If you paid, keep your proof of payment; these checks cannot establish whether you paid.');
    rawDetails(progress, {closed: purchase.closed}, ['purchase-closed']);
  }
  const stopNotice = $('provider-stop-notice'); stopNotice.replaceChildren();
  stopNotice.hidden = !purchase.stop;
  if (purchase.stop) paragraph(stopNotice, purchase.stop.message);
  providerStopStage = purchase.stop?.stage;
  el('m10-purchase-closed').textContent = !purchase.phase && purchase.closed?.startsWith('Stopped:') ? purchase.closed : '';
  const stranded = Boolean(payReadiness(purchase) && store.readiness?.expired);
  if (el('m10-purchase-exit').hidden === stranded) {
    el('m10-purchase-exit').hidden = !stranded;
    el('m10-purchase-details').hidden = true;
    el('m10-purchase-details').value = el('m10-purchase-copy-status').textContent = '';
    disarmArchive();
  }
  el('m10-purchase-archive').disabled = !enabled;
  const offersFailed = !providerCatalogue && !openPurchase(store) &&
    (defaultsFailed || (store.page_error_step === 'machine' && Boolean(store.error)));
  const offersRetry = el('m10-offers-retry');
  if (offersFailed !== Boolean(offersRetry.firstChild)) {
    offersRetry.replaceChildren();
    if (offersFailed) {
      paragraph(offersRetry, 'Could not load server offers.');
      const again = document.createElement('button');
      again.type = 'button'; again.textContent = 'Try again';
      again.addEventListener('click', () => defaultsFailed ? retryDefaults(again) : providerRequest({action: 'catalogue'}));
      offersRetry.append(again);
    }
  }
  el('m10-defaults-retry').hidden = !defaultsFailed;
  if (purchase.phase) {
    if (purchase.duplicate_orders?.length) {
      const ids = purchase.duplicate_orders.join(', ');
      const single = purchase.duplicate_orders.length === 1;
      const extra = single ? 'an extra machine' : 'extra machines';
      const used = purchase.vm_id ? ` This page will only use machine ${purchase.vm_id}.` : '';
      paragraph(progress, `The provider created ${extra} (${ids}) for this order.${used} This page leaves the ${single ? 'spare' : 'spares'} unpaid. The provider normally removes unpaid orders after about an hour.`);
    }
    if (purchase.payment_notice) paragraph(progress, purchase.payment_notice);
    if (purchase.stop_after && !purchase.stop) paragraph(progress, `If no machine appears by ${new Date(purchase.stop_after * 1000).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'})}, you can stop this purchase.`);
    if (purchase.candidates?.length) {
      paragraph(progress, purchase.candidates.length > 1 ? 'The provider holds more than one machine that matches this order. Choose the one this purchase uses; the others are left as they are and never invoiced here.' : 'Confirm the machine this purchase uses.');
      for (const candidate of purchase.candidates) {
        paragraph(progress, `Machine ${candidate.id}; created ${candidate.created}; address ${(candidate.addresses ?? []).map(address => address.ip).join(', ') || 'not allocated'}.`);
        const choose = document.createElement('button'); choose.type = 'button'; choose.textContent = `Use machine ${candidate.id}`; choose.disabled = !enabled;
        choose.addEventListener('click', () => providerRequest({action: 'choose', vm_id: candidate.id})); progress.append(choose);
      }
    }
    let purchaseLine;
    let controls;
    let invoiceLine;
    let invoiceText;
    let warning;
    if (purchase.payment) {
      invoiceAsked = null;
      const pay = purchase.payment;
      const recovered = purchase.recovered_invoice_deadline_ms !== undefined;
      const deadline = invoiceDeadline(purchase);
      const expired = invoiceExpired(deadline);
      const amountLine = paragraph(progress, shortMoney(boundInvoiceTotal(pay), pay.currency));
      amountLine.className = 'pay-amount';
      const payMeta = status => [
        purchase.machine,
        status,
        !pay.is_paid && pay.tax > 0 ? `${shortMoney(pay.amount, pay.currency)} + ${shortMoney(pay.tax, pay.currency)} tax` : null,
      ].filter(Boolean).join(' · ');
      purchaseLine = paragraph(progress, payMeta(pay.is_paid ? 'Paid' : expired ? 'Invoice expired' : 'Invoice awaiting payment'));
      purchaseLine.className = 'pay-meta';
      if (!pay.is_paid) {
        if (!expired) {
          controls = document.createElement('div');
          invoiceControls(controls, pay.data.lightning, deadline / 1000, lightningMillisats(pay), deadline);
          progress.append(controls);
        }
        const check = document.createElement('button'); check.type = 'button'; check.textContent = 'Check now'; check.disabled = !enabled;
        check.addEventListener('click', () => providerRequest({action:'payment_check'})); progress.append(check);
      }
      if (!pay.is_paid && !expired) {
        refreshProviderInvoice = () => {
          if (!invoiceExpired(deadline)) return;
          refreshProviderInvoice = undefined;
          purchaseLine.textContent = payMeta('Invoice expired');
          if (invoiceLine && invoiceText) invoiceLine.textContent = invoiceText('expired');
          if (store.state === 'unlocked' && !ceremony) $('step-machine-status').textContent = machineStepStatus(store);
          renderDeliverySummary(store);
          controls?.remove();
          if (recovered && warning) warning.remove();
        };
      }
    } else if (purchase.billing && purchase.phase === 'initial_invoice') {
      const quote = purchase.billing.terms;
      const amountLine = paragraph(progress, shortMoney(boundInvoiceTotal(quote), quote.currency));
      amountLine.className = 'pay-amount';
      // A later order can reuse the name of a closed one, but never its identity.
      const changed = invoiceAsked && invoiceAsked.order === JSON.stringify(purchase.identity) ? changedTerms(invoiceAsked.terms, quote) : undefined;
      if (changed) paragraph(progress, changed);
      purchaseLine = paragraph(progress, [
        purchase.machine,
        readableDuration(quote.time),
        quote.tax > 0 ? `${shortMoney(quote.amount, quote.currency)} + ${shortMoney(quote.tax, quote.currency)} tax` : null,
        purchase.auto_renewal_enabled === true ? 'auto-renews' : purchase.auto_renewal_enabled === false ? 'no auto-renew' : null,
        quote.processing_fee !== 0 ? `+${shortMoney(quote.processing_fee, quote.currency)} fee` : null,
      ].filter(Boolean).join(' · '));
      purchaseLine.className = 'pay-meta';
    } else {
      purchaseLine = paragraph(progress, `${purchase.machine}: ${purchaseStatus(purchase)}`);
      if (purchase.invoice_recovery_contact) paragraph(progress, `For help with this invoice, contact the machine provider at ${purchase.invoice_recovery_contact}.`);
    }
    const billingFold = detailFold(progress, purchase.payment ? 'Billing & invoice details' : 'Billing & quote details', ['purchase-billing', purchase.machine ?? null]);
    billingFold.dataset.billingDetails = '';
    paragraph(billingFold, `Machine provider: ${purchase.origin}`);
    paragraph(billingFold, `Automatic renewal: ${purchase.auto_renewal_enabled === true ? 'on' : purchase.auto_renewal_enabled === false ? 'off' : 'unknown'}. This page does not change it.`);
    if (purchase.billing) {
      const quote = purchase.billing.terms;
      paragraph(billingFold, `Price for the first period, before any account credit: ${readableMoney(boundInvoiceTotal(quote), quote.currency)} for ${readableDuration(quote.time)} (${readableMoney(quote.amount, quote.currency)}, tax ${readableMoney(quote.tax, quote.currency)}).`);
      if (quote.processing_fee !== 0) paragraph(billingFold, `Its processing fee of ${readableMoney(quote.processing_fee, quote.currency)} is not part of the Lightning invoice.`);
      if (purchase.selection && purchase.selection.charge.currency !== quote.currency) paragraph(billingFold, `This machine is priced in ${purchase.selection.charge.currency}: the provider converted the price into the sat amounts above at its own rate.`);
      paragraph(billingFold, `Initial Lightning quote: ${quote.amount}, plus tax ${quote.tax} and processing fee ${quote.processing_fee} (${quote.currency === 'BTC' ? 'millisats' : quote.currency + ' cents'}), covering ${quote.time} seconds. Review these terms before requesting the invoice. Refresh may update the quote.`);
    }
    if (purchase.payment) {
      const pay = purchase.payment;
      const deadline = invoiceDeadline(purchase);
      const expired = invoiceExpired(deadline);
      paragraph(billingFold, `Price, before any account credit: ${readableMoney(boundInvoiceTotal(pay), pay.currency)} (amount ${readableMoney(pay.amount, pay.currency)}, tax ${readableMoney(pay.tax, pay.currency)}).`);
      if (pay.processing_fee !== 0) paragraph(billingFold, `Its processing fee of ${readableMoney(pay.processing_fee, pay.currency)} is not part of the Lightning invoice.`);
      const invoiceStatus = pay.is_paid ? 'paid' : expired ? 'expired' : 'payment pending';
      const expiry = purchase.recovered_invoice_deadline_ms === undefined && purchase.invoice_deadline_ms === undefined
        ? `; expires ${pay.expires}` : deadline > 0 ? `; expires ${new Date(deadline).toISOString()}` : '';
      invoiceText = status => `Payment ${pay.id} for VM ${pay.vm_id}: ${status}${expiry}. Amount ${pay.amount}, tax ${pay.tax}, processing fee ${pay.processing_fee} (${pay.currency === 'BTC' ? 'millisats' : pay.currency + ' cents'}).`;
      invoiceLine = paragraph(billingFold, invoiceText(invoiceStatus));
    }
    rawDetails(billingFold, purchase, ['purchase-progress', purchase.machine]);
    if (purchase.payment && !purchase.payment.is_paid && (!invoiceExpired(invoiceDeadline(purchase)) || purchase.recovered_invoice_deadline_ms === undefined)) {
      warning = paragraph(progress, $('provider-approval-unpaid').textContent);
      warning.className = 'hint';
    }
    if (payReadiness(purchase)) {
      const readiness = store.readiness;
      if (readiness?.expired) paragraph(progress, 'Published host-key wait expired after three hours from recorded payment. First contact is stopped. This page cannot reinstall the machine: copy the details for the provider, then archive this purchase to start another.');
      else if (readiness?.inactive) {
        paragraph(progress, readiness.inactive === 'the page is hidden' ? 'Return to this page to continue checking the machine.' : readiness.inactive === 'the provider key is missing' ? 'Resupply the provider key to continue checking the machine.' : readiness.inactive === 'a command response is pending' ? 'Waiting for the earlier command before checking the machine.' : 'Machine checks are paused. Unlock again before continuing.');
        rawDetails(progress, readiness, ['readiness', purchase.machine]);
      }
      else {
        paragraph(progress, readinessWait(store));
        if (readiness?.checked_at) {
          const checked = paragraph(progress, 'Last machine check: ');
          const time = document.createElement('time');
          time.dateTime = new Date(readiness.checked_at).toISOString();
          time.title = `${time.dateTime} UTC`;
          time.textContent = localTime(readiness.checked_at);
          checked.append(time, '.');
        } else paragraph(progress, 'The machine has not been checked yet.');
      }
    }
    if (purchase.public_keys) {
      const covered = onRelayPass(store, purchase.relay);
      const relay = deployed || covered ? detailFold(progress, 'Relay details', ['purchase-relay', purchase.machine]) : progress;
      paragraph(relay, covered ? relayPassGuidance : deployed ? 'Registering the machine SSH public key with the provider does not enroll the relay. The deployment relay key is in use.' : 'Registering the machine SSH public key with the provider does not enroll the relay. Copy the separate relay public key and ask your relay operator to enroll it before configuration.');
      paragraph(relay, covered ? 'Relay public key of your pass:' : deployed ? 'Deployment relay public key:' : 'Relay public key — enroll this separately with the relay operator:');
      const publicKey = document.createElement('pre'); publicKey.textContent = purchase.public_keys.relay_pubkey; relay.append(publicKey);
    }
    if (purchase.target) paragraph(progress, `The machine’s published host key is saved. Press Start session ${purchase.machine} below to continue setup.`);
  }
  const history = $('purchase-history');
  history.replaceChildren();
  renderPurchaseHistory(history, store);
  const canReview = !purchase.phase || ['approved', 'registered', 'terms_changed', 'handed_off'].includes(purchase.phase);
  const chargeNote = entered ? 'With an account this page made for you, nothing is charged until you pay its first invoice yourself, in your wallet.' : 'Nothing is charged until you pay its first invoice yourself, in your wallet.';
  $('provider-approval-note').textContent = purchase.phase === 'terms_changed' ? `This records the new terms only. Then press Create the server to order the machine. ${chargeNote}` : `Approving orders this machine from the provider now. ${chargeNote}`;
  for (const control of $('provider-selection-form').elements) control.disabled = !enabled || !canReview;
  providerCloseState = {purchase, enabled};
  updateProviderClose();
  $('provider-resume').textContent = ['approved', 'registered'].includes(purchase.phase) ? 'Create the server' : 'Check the order again';
  const canInvoice = purchase.phase === 'initial_invoice' && Boolean(purchase.billing);
  $('provider-resume').hidden = !purchase.phase || ['handed_off', 'email_verification'].includes(purchase.phase)
    || canInvoice || (purchase.phase === 'payment_readiness' && Boolean(purchase.payment));
  $('provider-resume').classList.toggle('primary', !$('provider-resume').hidden);
  $('provider-invoice').hidden = !canInvoice;
  $('provider-invoice').classList.toggle('primary', canInvoice);
  showOrdering();
  const canCheckReadiness = Boolean(payReadiness(purchase) && !store.readiness?.expired);
  $('provider-check-readiness').hidden = !canCheckReadiness;
  $('provider-check-readiness').disabled = !enabled || !canCheckReadiness;
  renderDeliverySummary(store);
  if (store.state === 'unlocked') {
    if (!renewal && deployed && !saved) $('pass-mode').value = 'manual';
    recordHandover(purchase);
    showPass(Boolean(purchase.selection || saved));
    refreshSavedPass();
    const pendingRenewal = store.provider_configuration?.pending_paid_relay;
    if (!reconcileRenewal() && pendingRenewal && !renewalState.active) startPassRenewal(pendingRenewal);
  }
};
// One rule for "Order server", "Create the server" and "Get Lightning invoice". All three are off from
// the press until the worker has answered that request, or reports an error or a changed purchase. When
// a minute passes without any of these, the saved purchase is read again first, and only that answer
// gives the buttons back.
const ORDER_LIMIT_MS = 60000;
const ORDER_READ_MS = 5000;
function sendOrder(request) {
  if (ordering) return;
  orderUnanswered = undefined;
  ordering = {id: ++orderRequests, action: request.action, saved: JSON.stringify(renderedReport?.procurement)};
  ordering.timer = setTimeout(readOrder, ORDER_LIMIT_MS);
  providerRequest({...request, request: ordering.id});
  showOrdering();
}
function readOrder() {
  if (!ordering) return;
  const ask = !document.hidden && renderedReport?.state === 'unlocked';
  // One read at a time: the next one waits for its answer, or for as long as an order does.
  ordering.timer = setTimeout(readOrder, ask ? ORDER_LIMIT_MS : ORDER_READ_MS);
  if (!ask) return;
  ordering.read = ++orderRequests;
  providerRequest({action: 'read', request: ordering.read});
}
function endOrdering() {
  clearTimeout(ordering?.timer);
  ordering = undefined;
}
function orderAnswered(id, read) {
  if (!ordering || ![ordering.id, ordering.read].includes(id)) return;
  // A read that failed says nothing about the saved purchase: it is asked for again.
  if (id === ordering.read && !read) {
    clearTimeout(ordering.timer);
    ordering.timer = setTimeout(readOrder, ORDER_READ_MS);
    return;
  }
  if (id === ordering.read) orderUnanswered = ordering.saved;
  endOrdering();
  showOrdering();
}
function orderReported({state, procurement, error, page_error_step: step}) {
  if (state !== 'unlocked') return;
  const saved = JSON.stringify(procurement);
  // An error without the purchase says nothing about it, and one during the read may be of that read.
  if (ordering && (error && (!saved || saved === ordering.saved) ? step === 'machine' && !ordering.read : saved !== ordering.saved)) endOrdering();
  if (saved !== orderUnanswered) orderUnanswered = undefined;
}
function showOrdering() {
  const {purchase = {}, enabled} = providerCloseState ?? {};
  const terms = purchase.phase === 'terms_changed';
  orderBlocked = !enabled || Boolean(ordering) || (Boolean(purchase.phase) && !terms && purchase.phase !== 'handed_off') || providerSelectionDirty || !purchase.selection;
  for (const control of $('provider-approval-form').elements) control.disabled = orderBlocked;
  if (terms) {
    for (const name of ['provider-machine', 'provider-relay']) $(name).disabled = true;
  }
  $('provider-resume').disabled = !enabled || !purchase.phase || Boolean(ordering);
  $('provider-invoice').disabled = !enabled || purchase.phase !== 'initial_invoice' || !purchase.billing || Boolean(ordering);
  $('provider-ordering').hidden = ordering?.action !== 'approve' || terms;
  $('provider-unanswered').hidden = $('provider-unanswered-pay').hidden = !orderUnanswered;
  showApprovalHold();
}
$('provider-key-form').addEventListener('submit', event => {
  event.preventDefault();
  $('provider-key').value = '';
});
$('provider-catalogue').addEventListener('click', () => providerRequest({action: 'catalogue'}));
$('provider-selection-form').addEventListener('input', event => {
  // Picking a size replaces one typed earlier, which may belong to another offer.
  if (event.target === $('provider-offer')) $('provider-resources').value = '';
  updateProviderResources();
  $('provider-size-error').textContent = '';
  if ($('provider-offer').value) $('provider-size-missing').textContent = '';
  providerSelectionDirty = true; $('provider-approve-charge').checked = false;
  quoteRequest = undefined;
  orderBlocked = true;
  for (const control of $('provider-approval-form').elements) control.disabled = true;
});
// The size is chosen on the cards; the browser's own message would point at the next visible list.
$('provider-offer').addEventListener('invalid', event => {
  event.preventDefault();
  $('provider-size-missing').textContent = 'Choose a server size first.';
  $('provider-size-missing').scrollIntoView({block: 'center'});
});
$('provider-selection-form').addEventListener('submit', event => {
  event.preventDefault();
  const option = $('provider-offer').selectedOptions[0];
  if (!providerCatalogue || !option?.value || option.disabled) return;
  const [kind, id] = option.value.split(':');
  const offerId = Number(id);
  const imageId = Number($('provider-image').value);
  let resources = null;
  const error = $('provider-size-error');
  if (kind === 'custom') {
    const offer = providerCatalogue.offers.custom_template.find(offer => offer.id === offerId);
    const image = providerCatalogue.images.find(image => image.id === imageId);
    try {
      resources = JSON.parse($('provider-resources').value.trim() || option.dataset.resources);
    } catch {
      error.textContent = 'Enter valid custom resource JSON.';
      return;
    }
    const problem = customSizeProblem(offer, resources) ||
      (offer.cpu_arch && image?.cpu_arch && offer.cpu_arch !== image.cpu_arch
        ? 'Choose an operating system that supports this server’s CPU architecture.' : '');
    if (problem) {
      error.textContent = problem;
      return;
    }
  }
  error.textContent = $('provider-size-missing').textContent = '';
  workspace.reviewPurchase();
  quoteRequest = ++orderRequests;
  providerRequest({action: 'select', request: quoteRequest, choice: {offer_id: offerId, image_id: imageId, resources}});
});
$('provider-approval-form').addEventListener('submit', event => {
  event.preventDefault(); if (providerSelectionDirty || ordering || relayWait()) return;
  const purchase = renderedReport?.procurement;
  const renewalRelay = purchase?.phase === 'terms_changed' ? purchase.relay : undefined;
  if (approvalHeld()) return;
  if (passMode() === 'publisher' && !projectPass()) {
    $('pass-missing').hidden = false;
    return;
  }
  if (!hasRelayCoverage(renderedReport?.provider_configuration?.paid_relay)) {
    if (!projectPass()) $('pass-mode').value = 'direct';
    showPass();
    if (!passState.busy) sendPass('status');
    return;
  }
  if (projectPass()) projectChosen = true;
  workspace.approvePurchase($('provider-machine').value);
  sendOrder({action: 'approve', selection: providerDisplayedSelection, approval: {...providerDisplayedScope, machine: $('provider-machine').value, relay: renewalRelay ?? passUrl(), ...(renewalRelay && purchase?.class_answer ? {class_answer: purchase.class_answer} : {}), approve_charge: $('provider-approve-charge').checked, approve_maintained_access: $('provider-approve-access').checked}});
});
$('provider-email-form').addEventListener('submit', event => {
  event.preventDefault();
  const field = $('provider-email-address');
  const email = field.value;
  field.value = '';
  providerRequest({action:'email_send', email});
});
$('provider-email-check').addEventListener('click', () => providerRequest({action:'email_check'}));
$('provider-email-reissue').addEventListener('click', () => providerRequest({action:'email_reissue'}));
$('provider-resume').addEventListener('click', () => sendOrder({action: 'resume'}));
$('provider-invoice').addEventListener('click', () => {
  const terms = providerDisplayedBilling?.terms;
  invoiceAsked = terms ? {order: JSON.stringify(renderedReport?.procurement?.identity), terms} : null;
  sendOrder({action: 'initial_invoice', billing: providerDisplayedBilling});
});
$('provider-check-readiness').addEventListener('click', () => providerRequest({action: 'readiness_check'}));
const clearPocInputs = () => {
  pocKeySubmission = null;
  defaultsEdited.delete('poc-relay');
  $('poc-relay').value = deploymentRelay ?? '';
  providerMachineTyped = false;
  rawFoldChoices.clear();
  endedSessionFolds.clear();
  providerCatalogue = null;
  providerCompletedMachine = null;
  providerSelectionDirty = true;
  providerReviewToken = null;
  providerDisplayedBilling = null;
  invoiceAsked = null;
  providerDisplayedSelection = null;
  providerDisplayedScope = null;
  $('provider-catalogue-view').replaceChildren();
  $('provider-selection-view').replaceChildren();
  $('provider-progress').replaceChildren();
  refreshProviderInvoice = undefined;
  $('provider-key').value = '';
  $('provider-email-address').value = '';
  creditGoalDrafts.clear();
  requestDrafts.clear();
  creditTemplateDrafts.clear();
  goalTemplateDrafts.clear();
  setupDrafts.clear();
  startDrafts.clear();
  keyWork.clear();
  taskLimitDrafts.clear();
  pocKeyRefusal = '';
  for (const field of $('poc').querySelectorAll('input[id^="tau-"]')) {
    if (field.type === 'checkbox') field.checked = false;
    else if (!defaultsInputs.includes(field.id.slice(4))) field.value = field.id === 'tau-poc-port' ? field.defaultValue : '';
  }
  $('poc-elevation').value = '';
  $('poc-public-keys').replaceChildren();
};
const payReadiness = purchase => purchase.payment?.is_paid && !purchase.target;

const templateControls = (parent, template, draft) => {
  const options = new Map();
  for (const value of template.options) {
    const label = document.createElement('label');
    const option = document.createElement('input');
    option.type = 'checkbox'; option.dataset.templateOption = value.name;
    option.checked = draft.options[value.name] ?? value.default;
    option.addEventListener('change', () => { draft.options[value.name] = option.checked; });
    label.append(option, document.createTextNode(value.label));
    parent.append(label); options.set(value.name, option);
  }
  const inputs = new Map();
  for (const value of template.inputs ?? []) {
    const label = document.createElement('label');
    const input = document.createElement('input');
    input.type = 'text'; input.dataset.templateInput = value.name;
    input.value = draft.inputs[value.name] ?? '';
    input.addEventListener('input', () => { draft.inputs[value.name] = input.value; });
    label.append(document.createTextNode(value.label), input);
    parent.append(label); inputs.set(value.name, input);
  }
  return () => ({
    options: Object.fromEntries([...options].map(([name, option]) => [name, option.checked])),
    inputs: Object.fromEntries([...inputs].map(([name, input]) => [name, input.value])),
  });
};

const startInputs = (row, machine, initialGoal = '', documentSource = true, creditMode = false, templates = [], defaultTemplateSelected = false, controlCenterStarted = false) => {
  const goal = document.createElement('textarea'); if (creditMode) goal.dataset.creditGoal = machine; goal.dataset.startGoal = machine;
  const suggested = workspace.goalFor(machine);
  const request = workspace.requestFor(machine);
  goal.setAttribute('aria-label', 'Goal before Start session');
  if (request !== undefined) {
    // The chat's request, as the user wrote it, to edit before Start.
    const edited = requestDrafts.get(machine);
    goal.value = edited?.request === request ? edited.text : request;
    goal.addEventListener('input', () => requestDrafts.set(machine, {request, text: goal.value}));
    const label = document.createElement('label');
    label.append(document.createTextNode('Your goal, from the chat. Edit it before you start:'), goal);
    row.append(label);
    return () => ({goal: goal.value, document_source: null});
  }
  goal.value = suggested ?? creditGoalDrafts.get(machine) ?? initialGoal;
  if (suggested !== undefined) {
    goal.readOnly = true;
    detailFold(row, 'Review the goal for this work', ['start-goal', machine]).append(goal);
    const standard = workspace.standardFor(machine);
    return () => ({goal: goal.value, document_source: null, ...(standard && {template: standardSetup, options: standard})});
  }
  goal.addEventListener('input', () => creditGoalDrafts.set(machine, goal.value));
  const source = document.createElement('input'); source.type = 'url'; source.dataset.documentSource = '';
  source.setAttribute('aria-label', 'Optional document source (https URL)');
  source.value = startDrafts.get(machine)?.[1] ?? '';
  source.addEventListener('input', () => startDrafts.set(machine, ['', source.value]));
  paragraph(row, 'Acting on a goal with no brief');
  const template = templates.find(value => value.id === 'control-center@1');
  let selected;
  let values;
  if (template) {
    const draft = creditTemplateDrafts.get(machine) ?? {selected: defaultTemplateSelected, startedSeen: controlCenterStarted, options: {}, inputs: {}};
    if (controlCenterStarted && !draft.startedSeen) {
      draft.selected = false;
      draft.startedSeen = true;
    }
    creditTemplateDrafts.set(machine, draft);
    const label = document.createElement('label');
    selected = document.createElement('input');
    selected.type = 'checkbox'; selected.dataset.creditTemplate = template.id; selected.checked = draft.selected;
    selected.addEventListener('change', () => { draft.selected = selected.checked; draft.startedSeen = controlCenterStarted; });
    goal.addEventListener('input', () => {
      if (goal.value.length && selected.checked) selected.checked = draft.selected = false;
    });
    label.append(selected, document.createTextNode('Use the Control center template'));
    row.append(label); paragraph(row, template.text);
    values = templateControls(row, template, draft);
    const goalLabel = document.createElement('label');
    goalLabel.append(document.createTextNode('Or write your own goal instead:'), goal);
    row.append(goalLabel);
  } else row.append(goal);
  if (documentSource) row.append(source);
  return () => ({goal:goal.value, document_source:selected?.checked ? null : source.value || null,
    ...(selected?.checked ? {template: template.id, ...values()} : {})});
};

const renderPoc = (store) => {
  if (typeof store.credit_started_machine === 'string') {
    creditGoalDrafts.delete(store.credit_started_machine);
    creditTemplateDrafts.delete(store.credit_started_machine);
  }
  const worker = snapshotWorker();
  const enabled = store.state === 'unlocked' && !ceremony &&
    !['suspended', 'reconciling', 'ended'].includes(store.lifecycle_state);
  for (const content of document.querySelectorAll('.requires-store')) content.hidden = store.state !== 'unlocked';
  for (const control of $('poc').querySelectorAll('input, select, button')) {
    if (!control.closest('#tau-setup, #tau-task-setup, #tau-task-progress, #tau-session-controls, [data-rental-part]')) control.disabled = !enabled;
  }
  renderProvider(store, enabled);
  renderCredit(store, enabled);
  const restored = (store.sessions ?? []).find(s => s.session_state !== 'ended' && !s.no_ai)?.inference_configuration;
  if (restored && store.poc_configuration?.key_set !== true) { $('poc-endpoint').value = restored.endpoint; $('poc-model').value = restored.model; }
  if (['locked', 'none', 'refused', 'lost', 'starting'].includes(store.state) || store.lifecycle_state === 'ended') clearPocInputs();
  renderPocKeyStatus(store);
  const targets = $('poc-targets');
  targets.replaceChildren();
  for (const target of store.poc_targets ?? []) {
    const row = document.createElement('section');
    row.dataset.workMachine = target.machine;
    paragraph(row, `${target.machine} is ready for setup.`);
    const connection = detailFold(row, 'Connection details', ['target-connection', target.machine]);
    paragraph(connection, `Connect to ${target.host} on port ${target.port} as ${target.user}. ${target.elevation === 'sudo -n' ? 'Commands can use administrator access without a password.' : target.elevation === 'none' ? 'Commands use this login’s normal access.' : 'Open Details for command access settings.'}`);
    paragraph(connection, `Trusted machine host key: ${target.pin}`);
    rawDetails(connection, target, ['target', target.machine]);
    if (target.file_access_available) renderMachineFiles(row, target.machine, enabled, worker);
    else if (target.file_access_unavailable_message) paragraph(row, target.file_access_unavailable_message);
    const liveSession = (store.sessions ?? []).find(session => session.session_state !== 'ended' && (session.bound_set ?? []).includes(target.machine));
    if (liveSession) creditTemplateDrafts.delete(target.machine);
    if (target.hermes_ai_key) paragraph(row, `Hermes's AI key: ${aiKeyTerms(target.hermes_ai_key.cap, target.hermes_ai_key.reset_period, target.hermes_ai_key.expires)}. ${target.hermes_ai_key.reset_period === 'monthly' ? 'At the limit, wait for the next calendar month or explicitly press Renew AI key. A reset adds no credit, pays no rent and charges no wallet.' : "When Hermes answers 'HTTP 402 … usage limit exceeded', the key is used up: press Renew AI key."}`);
    if (target.hermes_ai_key_placement_unknown) paragraph(row, 'The newest AI key’s placement outcome is unknown.');
    else if (target.hermes_ai_key_not_installed) paragraph(row, 'A newer key was created but not installed; press Renew AI key to try again.');
    if (target.ai_key_renewal_available) {
      const button = document.createElement('button');
      button.type = 'button'; button.textContent = 'Renew AI key';
      button.disabled = !enabled;
      button.addEventListener('click', () => {
        button.disabled = true;
        if (liveSession) {
          if (!renewalDrafts.has(target.machine)) {
            const id = Array.from(crypto.getRandomValues(new Uint8Array(24)), byte => byte.toString(16).padStart(2, '0')).join('');
            renewalDrafts.set(target.machine, {identity: liveSession.identity, id});
          }
          renderTasks(store);
        }
        button.disabled = !enabled;
      });
      row.append(button);
    } else if (target.ai_key_renewal_unavailable_message) paragraph(row, target.ai_key_renewal_unavailable_message);
    const creditSession = (store.sessions ?? []).some(session => session.credit_backed && session.session_state !== 'ended' && (session.bound_set ?? []).includes(target.machine));
    const creditChoice = store.credit?.selected || !store.poc_configuration?.key_set;
    const readingCredit = store.credit?.account && store.credit.balance === null && !store.credit_error;
    // The standard setup starts without an AI connection; credit pays only for help asked for later.
    const standard = !liveSession && Boolean(workspace.standardFor(target.machine));
    const useCredit = creditSession || (creditChoice && (standard || Boolean(store.credit?.account)));
    const configuration = document.createElement('p');
    if (useCredit) configuration.dataset.inferenceApproval = '';
    else configuration.textContent = `Inference endpoint: ${store.poc_configuration?.configuration?.endpoint ?? 'unavailable'}; model: ${store.poc_configuration?.configuration?.model ?? 'unavailable'}.`;
    row.append(configuration);
    if (liveSession) paragraph(row, `A session is running for ${target.machine}. Its progress is on the task card above.`);
    else if (standard) paragraph(row, `The standard setup needs no AI credit. Farseed runs its own fixed steps on ${target.machine}. Only if a step fails and you ask for its help does that step’s output go to an AI.`).dataset.standardStart = '';
    else paragraph(row, `Start session approves the selected AI connection for ${target.machine}.`);
    const blocked = liveSession ? undefined : workspace.startBlock(target.machine);
    if (blocked) {
      const note = paragraph(row, blocked.text); note.dataset.startBlock = '';
      const check = document.createElement('pre'); check.textContent = blocked.command;
      const copy = document.createElement('button'); copy.type = 'button'; copy.textContent = 'Copy the disk check'; copy.dataset.startBlockCopy = '';
      copy.addEventListener('click', async () => {
        try { await navigator.clipboard.writeText(blocked.command); copy.textContent = 'Copied'; }
        catch { copy.textContent = 'Select and copy the text above'; }
      });
      row.append(check, copy);
    }
    const defaultTemplateSelected = store.procurement?.machine === target.machine &&
      store.procurement?.approved_selection?.image?.distribution === 'nixos' && !target.control_center_started;
    const inputs = liveSession ? null : startInputs(row, target.machine, '', !useCredit, useCredit, store.goal_templates, defaultTemplateSelected, target.control_center_started);
    // The standard setup's session needs no credit account; there is nothing to tell about one then.
    if (liveSession && creditSession && (store.credit || !creditChoice)) {
      paragraph(row, creditChoice ? store.credit.disclosure : 'Inference uses your own AI key. Your provider sets the billing limits.');
      if (store.credit_error) paragraph(row, store.credit_error);
      paragraph(row, 'Use New key if the session’s AI key runs out or to switch back to the session’s credit configuration.');
    } else if (!liveSession && useCredit && !standard) {
      paragraph(row, store.credit.disclosure);
      if (readingCredit) paragraph(row, 'Reading AI credit balance…');
      else if (store.credit_error) paragraph(row, store.credit_error);
      else if (!store.credit.can_start) paragraph(row, creditBalanceText(store.credit));
    }
    for (const [kind, label] of [['poc_bind', 'Start session'], ['poc_public_keys', 'Show public keys']]) {
      if (liveSession && kind === 'poc_bind') continue;
      const button = document.createElement('button');
      button.type = 'button';
      button.disabled = !enabled || (kind === 'poc_bind' && (Boolean(blocked) || (useCredit ? !standard && !store.credit?.can_start : !store.poc_configuration?.configuration)));
      button.textContent = `${label} ${target.machine}`;
      if (kind === 'poc_bind') button.dataset.m2Start = '';
      else button.dataset.m4PublicKeys = '';
      button.addEventListener('click', () => {
        button.disabled = true;
        if (kind === 'poc_bind') workspace.startWork(target.machine);
        else foldChoices.set('task', true);
        if (kind === 'poc_bind' && useCredit) worker.postMessage({credit_request:{action:'start',machine:target.machine,...inputs(),endpoint:$('poc-endpoint').value,model:$('poc-model').value}});
        else worker.postMessage({ [kind]: { machine: target.machine, ...(kind === 'poc_bind' ? inputs() : {}) } });
      });
      if (kind === 'poc_bind') startDisclosure(row);
      row.append(button);
      if (kind === 'poc_bind' && inputs) {
        // ARC-36a: work that needs a spending key asks for what this class forbids, so the conflict
        // and its question show, and Start waits, for as long as the work asks for it. The Control
        // center always needs one; for any other work the operator says so here.
        const conflict = document.createElement('section');
        conflict.dataset.classConflict = target.machine;
        if (target.ai_key_class_conflict) {
          paragraph(conflict, target.ai_key_class_conflict);
          askClass(conflict, target.machine, worker);
          for (const answer of conflict.querySelectorAll('button')) answer.disabled = !enabled;
        } else if (target.ai_key_refusal) paragraph(conflict, target.ai_key_refusal);
        const needsKey = document.createElement('input');
        needsKey.type = 'checkbox'; needsKey.dataset.needsAiKey = target.machine;
        needsKey.checked = keyWork.has(target.machine);
        needsKey.addEventListener('change', () => { keyWork[needsKey.checked ? 'add' : 'delete'](target.machine); });
        const label = document.createElement('label');
        label.append(needsKey, document.createTextNode('An application in this work, such as Hermes, needs its own AI key paid from your balance'));
        const ready = !button.disabled;
        const settle = () => {
          // The standard setup gives no application an AI key.
          const template = Boolean(inputs().template) && !standard;
          label.hidden = standard || !conflict.childElementCount || template;
          conflict.hidden = standard || !conflict.childElementCount || !(template || needsKey.checked);
          button.disabled = !ready || !conflict.hidden;
        };
        row.addEventListener('input', settle);
        row.addEventListener('change', settle);
        settle();
        button.before(...(useCredit ? [label] : []), conflict);
      }
    }
    for (const session of store.sessions ?? []) {
      if (!session.credit_backed || session.session_state === 'ended' || !(session.bound_set ?? []).includes(target.machine)) continue;
      const button = document.createElement('button'); button.type = 'button'; button.textContent = 'New key'; button.dataset.creditNewKey = session.identity; button.disabled = !enabled;
      button.addEventListener('click', () => { button.disabled = true; worker.postMessage({credit_request: {action:'new_key', session:session.identity}}); });
      row.append(button);
    }
    targets.append(row);
  }
  updateInferenceFacts();
  if (store.poc_keys && enabled) {
    const slot = $('poc-public-keys');
    slot.replaceChildren();
    pocKeyRefusal = store.poc_keys.refused ?? '';
    if (!store.poc_keys.refused) {
      paragraph(slot, `Public keys for ${store.poc_keys.machine}`);
      const keyRelay = (store.poc_targets ?? []).find(target => target.machine === store.poc_keys.machine)?.relay;
      paragraph(slot, onRelayPass(store, keyRelay) ? relayPassGuidance : store.provider_configuration?.relay_deployed ? 'Registering the machine SSH public key with the provider does not enroll the relay. The deployment relay key is in use.' : 'Registering the machine SSH public key with the provider does not enroll the relay. Copy the separate relay public key and ask your relay operator to enroll it before configuration.');
      for (const [field, label] of [['authorized_keys', 'SSH authorized_keys line'], ['relay_pubkey', 'Relay AUTH public key']]) {
        // The line to install carries this device's Farseed tag, so Devices can list, rotate and revoke it.
        const value = String((field === 'authorized_keys' ? store.poc_keys.tagged : undefined) ?? store.poc_keys[field] ?? '');
        paragraph(slot, label);
        const text = document.createElement('pre');
        text.textContent = value;
        const copy = document.createElement('button');
        copy.type = 'button';
        copy.textContent = `Copy ${label}`;
        copy.addEventListener('click', async () => {
          try { await navigator.clipboard.writeText(value); copy.textContent = 'Copied'; }
          catch { copy.textContent = 'Select and copy the text above'; }
        });
        slot.append(text, copy);
      }
    }
  } else if (!enabled) {
    $('poc-public-keys').replaceChildren();
    pocKeyRefusal = '';
  }
};
$('poc-inference-form').addEventListener('submit', event => {
  event.preventDefault();
  const field = $('poc-key');
  if (!worker || $('store').dataset.state !== 'unlocked') {
    $('poc-key-status').textContent = 'Unlock the store before setting the key. Your entry has been kept.';
    return;
  }
  const bytes = new TextEncoder().encode(field.value);
  try {
    worker.postMessage({ poc_configure: {
      endpoint: $('poc-endpoint').value,
      model: $('poc-model').value,
      key: bytes,
      sessions: (taskDetailsStore.sessions ?? []).filter(session => session.session_state !== 'ended').map(session => session.identity).sort(),
    } }, [bytes.buffer]);
    field.value = '';
    pocKeySubmission = 'submitting';
    renderPocKeyStatus(taskDetailsStore);
  } catch {
    $('poc-key-status').textContent = 'The worker could not receive the key. Your entry has been kept; unlock again before retrying.';
  } finally {
    if (bytes.byteLength) bytes.fill(0);
  }
});
// Connect server tests the connection first; the workspace saves the server once it answers.
$('poc-target-form').addEventListener('submit', event => {
  event.preventDefault();
  workspace.connect();
});
const workspace = createWorkspace({
  refresh: () => render(taskDetailsStore ?? {state: 'starting'}, true),
  newestFirst: newerTaskFirst,
  checksPassed: deliveryTaskChecksPassed,
  describeWork,
  openFold: (name, open) => {
    foldChoices.set(name, open);
    $(`step-${name}-fold`).open = open;
  },
  defaultRelay: () => deploymentRelay,
  projectRelay: () => publisherRelay?.url,
  endSession: identity => worker.postMessage({task: {action: 'end-session', session: identity}}),
  goOn: (task, session) => goOnFixed(task, session, worker),
  rental: {open: () => rental?.open(), waits: () => rental?.waits(), active: () => rental?.active(), use: value => rental?.use(value),
    label: name => rental?.label(name), withoutServer: name => rental?.withoutServer(name)},
  post: message => worker?.postMessage(message),
  // Where a key that the credit pays works: the deployment's AI service, or the one entered for the credit.
  aiDefaults: () => [deploymentFields, !taskDetailsStore?.poc_configuration?.key_set && {chat_endpoint: $('poc-endpoint').value, model: $('poc-model').value}]
    .find(fields => fields?.chat_endpoint && fields.model),
});
// The second server provider, when the settings name one.
rental = createProvider({
  post: message => worker?.postMessage(message),
  workspace,
  relay: {
    url: passUrl, paid: paidPass, cost: relayCost, goBuy: leadToPass,
    // A quote is asked for only once a server is under review.
    show: () => { if (paidPass() && !passState.status && !passState.busy) showPass(); },
    hold: () => ({held: approvalHeld(), wait: relayWait(), first: passFirst()}),
    check: url => askRelay({url, op: 'status'}),
    record: recordRental,
    // How long the saved pass lasts, for a server that is reached with it, and whether it can be renewed now.
    lasts: machine => {
      const saved = renderedReport?.provider_configuration?.paid_relay, at = savedPass.expires * 1000;
      const over = ['expired', 'revoked'].includes(savedPass.reason) || at <= Date.now();
      if (savedPass.url !== saved || !affectedPaidServers(saved).includes(machine) || !over && !(at > 0)) return undefined;
      return {at, over, renew: !$('pass-alert').hidden && !$('pass-renew').hidden};
    },
    renew: () => {
      workspace.go('home');
      $('pass-renew').scrollIntoView({block: 'center'});
      $('pass-renew').focus({preventScroll: true});
    },
    drop: () => { for (const id of [...relayAsked.keys()]) receivePass(id, {status: 'unavailable'}); },
  },
  showInvoice: (parent, invoice, expires, sats) => invoiceControls(parent, invoice, expires,
    {currency: 'BTC', millisats: BigInt(sats) * 1000n}, expires * 1000),
  weakPassphrase: () => weakPassphrase,
});
// The deployment's public chat endpoint and model: what prepaid credit is configured with.
let deploymentFields;
const conversation = createConversation({
  post: message => worker?.postMessage(message),
  workspace,
  defaults: () => deploymentFields,
  creditUsdPerSat,
});
let worker;
let firstStart = true;
const setLoadingText = text => {
  const line = $('loading-text');
  if (line.textContent !== text) line.textContent = text;
};

// A load that stops making progress for this long offers Retry (a new worker fetches the app again).
const STALL_MS = 30000;
let stallTimer;
const loadRetry = el('m10-load-retry');
const watchStall = onStall => {
  clearTimeout(stallTimer);
  loadRetry.hidden = true;
  stallTimer = setTimeout(onStall, STALL_MS);
};
// After a wrong passphrase the refused worker is replaced: until the fresh one reports its locked
// store, an Unlock press waits here instead of being lost.
let recovering = null;
const dropRecovery = () => {
  clearTimeout(recovering?.timer);
  recovering?.pending?.bytes.fill(0);
  recovering = null;
};
// `quiet` replaces the worker behind a screen that stays usable.
const start = ({quiet = false} = {}) => {
  unlockPageMarks = null;
  if (!firstStart) {
    workspace.workerChanged();
    heldReleasing.clear();
    clearDetails();
    latestHoldings = undefined;
    resetPageAggregate();
  }
  worker = firstStart ? firstWorker : new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
  firstStart = false;
  clearTimeout(stallTimer);
  loadRetry.hidden = true;
  if (!quiet) {
    resetRelaySession();
    dropRecovery();
    $('loading').hidden = false;
    setLoadingText('Loading the app…');
    $('store').inert = $('poc').inert = true;
  }
  goalOutcomes.clear();
  show('starting', 'Starting the harness…');
  if (!quiet) render({ state: 'starting' });
  suspended = false;
  ceremony = false;
  const current = worker;
  const watchWorker = () => watchStall(() => {
    if (worker !== current) return;
    if (quiet) current.onerror({message: 'the app did not reopen'});
    else {
      setLoadingText('This is taking long. Check your connection.');
      loadRetry.hidden = false;
    }
  });
  const incarnation = crypto.randomUUID();
  current.generation = '0';
  const nativePost = current.postMessage.bind(current);
  current.sendAt = (request, transfer, generation) => nativePost({incarnation, generation, request}, transfer);
  current.postMessage = (request, transfer) => current.sendAt(request, transfer, current.generation);
  let deploymentMaterial;
  void defaultsReady.then(material => {
    if (worker !== current) return;
    deploymentMaterial = material;
    deploymentFields = material.fields;
    const key = new TextEncoder().encode(material.relay_key ?? '');
    try { nativePost({initialize: incarnation, presence: {visible: document.visibilityState === 'visible', online: navigator.onLine}, deployment: {origin: material.provider_origin, key, public_fields: JSON.stringify(material.fields ?? {})}}, [key.buffer]); }
    finally { if (key.byteLength) key.fill(0); }
  });
  worker.onmessage = ({ data }) => {
    if (data.relay_pass) {
      if (worker === current && data.relay_pass.generation === current.generation) {
        receivePass(data.relay_pass.id, data.relay_pass.value);
        rental.draw();
      }
      return;
    }
    if (data.provisiond) {
      if (worker === current) rental.receive(data.provisiond);
      return;
    }
    if (data.machine_file_list) { receiveMachineFileList(data.machine_file_list, current); return; }
    if (data.server_health) {
      if (worker === current && data.server_health.generation === current.generation) workspace.receiveHealth(data.server_health);
      return;
    }
    if (data.devices) {
      if (worker === current && data.devices.generation === current.generation) workspace.receiveDevices(data.devices);
    }
    if (data.pairing_keys) {
      if (worker === current && data.pairing_keys.generation === current.generation) workspace.receivePairingKeys(data.pairing_keys);
      return;
    }
    if (data.pair_trial) {
      if (worker === current && data.pair_trial.generation === current.generation) workspace.receiveTrial(data.pair_trial);
      return;
    }
    if (data.conversation) {
      if (worker === current) conversation.receive(data.conversation);
      return;
    }
    if (data.connect) {
      if (worker === current && data.connect.generation === current.generation) workspace.receiveConnect(data.connect);
      return;
    }
    if (data.restore_points) {
      if (worker === current && data.restore_points.generation === current.generation) workspace.receivePoints(data.restore_points);
      return;
    }
    if (data.machine_file_download) {
      receiveFileDownload({...data.machine_file_download, id: `machine:${data.machine_file_download.machine}`, offer: data.machine_file_download.name}, current);
      return;
    }
    if (data.file_download) { receiveFileDownload(data.file_download, current); return; }
    if (data.page_aggregate) { if (worker === current) receivePageAggregate(data.page_aggregate); return; }
    if (data.task_details) { receiveTaskDetails(data.task_details, current); return; }
    if (typeof data.task_details_unavailable === 'string') { receiveTaskDetails({request: data.task_details_unavailable, error: true}, current); return; }
    if (data.delivery_details) { receiveDeliveryDetails(data.delivery_details, current); return; }
    if (typeof data.delivery_details_unavailable === 'string') { receiveDeliveryDetails({request: data.delivery_details_unavailable, error: true}, current); return; }
    if (worker !== current) return;
    if (['waiting', 'rejected', 'applied', 'cancelled'].includes(data.poc_configure_status)) {
      if (data.poc_configure_status === 'applied' && (deliveryDetails.commands.size || taskKeyDetails.size)) {
        deliveryDetails.commands.clear();
        taskKeyDetails.clear();
        render(taskDetailsStore, true);
      }
      pocKeySubmission = ['applied', 'cancelled'].includes(data.poc_configure_status) ? null : data.poc_configure_status;
      renderPocKeyStatus(data.poc_configure_status === 'applied' ? {poc_configuration: {key_set: true}} : taskDetailsStore);
      return;
    }
    if (data.unlock_timings) {
      $('store').dataset.unlockTimings = JSON.stringify(data.unlock_timings);
      return;
    }
    if (data.unlock_worker_timings) {
      $('store').dataset.unlockWorkerTimings = JSON.stringify(data.unlock_worker_timings);
      return;
    }
    if (data.app_load_failed === true) {
      current.onerror({message: 'the app did not load'});
      return;
    }
    if (data.app_loading) {
      if (quiet || !$('loading').hidden) watchWorker();
      const {loaded, total, complete} = data.app_loading;
      setLoadingText(total
        ? `Loading the app: ${(loaded / 1000000).toFixed(1)} of ${(total / 1000000).toFixed(1)} MB${complete ? ' — preparing the app…' : ''}`
        : complete ? 'Preparing the app…' : 'Loading the app…');
      return;
    }
    if (typeof data.deployment_ready === 'boolean') {
      publishDefaults(deploymentMaterial, data.deployment_ready);
      return;
    }
    if (data.requirements_store) {
      const { state, error, reason, ...rest } = JSON.parse(data.requirements_store);
      data = { store: { store_state: state, ...(error ? { store_error: error } : {}), ...(reason ? { store_reason: reason } : {}), ...rest } };
    }
    if (worker !== current) return;
    if (typeof data.fleet_vault === 'string') {
      workspace.setVault(data.fleet_vault);
      return;
    }
    if (typeof data.vault_erased === 'boolean') {
      if (!data.vault_erased) {
        el('m10-erase').disabled = false;
        el('m10-erase-status').textContent = 'The vault could not be erased. Close other Farseed tabs, then try again.';
        return;
      }
      // The erased vault's worker still holds its state: a new one finds no store.
      worker = undefined;
      current.terminate();
      unlockNotice = '';
      redisplay = false;
      $('passphrase').value = $('confirm').value = '';
      start();
      return;
    }
    if (data.server_list && typeof data.server_list === 'object') {
      renderServerList(data.server_list);
      return;
    }
    if (data.provider_reply) {
      passOfferAnswered(data.provider_reply);
      orderAnswered(data.provider_reply, data.provider_read);
      return;
    }
    if ('credit_leftover' in data) {
      // Only redraw the credit step when showing or clearing a leftover-key line.
      if (renderedReport?.state !== 'unlocked' || !renderedReport.credit) return;
      if (data.credit_leftover === null && !renderedReport.credit.leftover) return;
      renderedReport.credit.leftover = data.credit_leftover;
      renderCredit(renderedReport, !ceremony && !['suspended', 'reconciling', 'ended'].includes(renderedReport.lifecycle_state));
      workspace.render();
      return;
    }
    if (typeof data.store?.lifecycle_generation === 'string' && current.generation !== data.store.lifecycle_generation) {
      if (current.generation !== '0') {
        workspace.workerChanged();
        heldReleasing.clear();
      }
      // The worker drops a request from an earlier generation unanswered: check again under this one.
      resetPageAggregate();
      current.generation = data.store.lifecycle_generation;
      dropRelayRequests();
    }
    if (data.harness_ready) {
      if (!quiet) clearTimeout(stallTimer);
      loadRetry.hidden = true;
      $('loading').hidden = true;
      $('store').inert = $('poc').inert = false;
      show('ready', `Harness ready (spec ${data.harness_ready}).`);
    }
    else if (data.store) {
      if (quiet) clearTimeout(stallTimer);
      const marks = unlockPageMarks;
      const received = marks ? unlockNow() : null;
      const { store_state: state, store_error: error, store_reason: reason, ...rest } = data.store;
      if (state === 'refused' && reason === WRONG_PASSPHRASE) {
        // A wrong passphrase and a changed envelope fail the same way, so the notice names both.
        // `STA-23` keeps the refused worker closed. A fresh worker reopens the same vault locked:
        // nothing is erased, the page is not reloaded and the passphrase field stays in use.
        const again = current.redisplayAttempt === true;
        worker = undefined;
        current.terminate();
        unlockNotice = 'The vault did not open. The passphrase may be wrong, or the saved vault was changed. Try again.';
        start({quiet: true});
        redisplay = again;
        recovering = {pending: null, timer: null};
        render({ state: 'locked', error: unlockNotice });
        $('passphrase').focus();
        return;
      }
      if (recovering) {
        if (state === 'in-use') {
          // The replaced worker's lock can take a moment to free; another tab may also have taken it.
          recovering.timer ??= setTimeout(() => {
            if (worker !== current || !recovering) return;
            dropRecovery();
            unlockNotice = '';
            render({ state: 'in-use' });
          }, 3000);
          return;
        }
        const pending = recovering.pending;
        recovering.pending = null;
        dropRecovery();
        if (state === 'locked' && pending) {
          current.redisplayAttempt = pending.operation === 'seed_backup_redisplay';
          current.postMessage({ [pending.operation]: pending.bytes }, [pending.bytes.buffer]);
          return;
        }
        pending?.bytes.fill(0);
      }
      if (state === 'unlocked' || state === 'none') unlockNotice = '';
      if (rest.goal_outcome) goalOutcomes.set(rest.goal_outcome.session, rest.goal_outcome.outcome);
      orderReported({state, error, ...rest});
      if (marks) marks.rendering = true;
      const renderStarted = marks ? unlockNow() : null;
      render({ state, error: error ?? (state === 'locked' && unlockNotice ? unlockNotice : undefined), reason, ...rest });
      recheckRelay({state, ...rest});
      if (marks) {
        const renderEnded = unlockNow();
        unlockPageMarks = null;
        $('store').dataset.unlockPageTimings = JSON.stringify({
          press_to_store_ms: Math.round(received - marks.pressed),
          render_ms: Math.round(renderEnded - renderStarted),
          cards_ms: Math.round(marks.cards_ms), cards: marks.cards, card_nodes: marks.card_nodes,
        });
      }
    }
    else if (data.command_result) renderCommandResult(data.command_result);
    else if (Object.keys(data).length === 1 && typeof data.seed_backup_display === 'string') {
      if (document.visibilityState === 'hidden') { lock(); return; }
      clearWords();
      const list = document.createElement('ol');
      list.id = 'tau-seed-backup-words';
      for (const word of data.seed_backup_display.split(' ')) {
        const item = document.createElement('li');
        item.textContent = word;
        list.append(item);
      }
      $('seed-backup-words-slot').append(list);
    }
    else if (typeof data.harness_error === 'string') {
      // The reason stays out of the message: the plain line names the button that helps.
      $('loading').hidden = false;
      loadRetry.hidden = false;
      show('failed', 'Farseed could not start in this browser. Press Retry. If it fails again, this browser may not support Farseed.');
    }
  };
  worker.onerror = (event) => {
    if (worker !== current) return;
    unlockPageMarks = null;
    current.terminate();
    dropRecovery();
    unlockNotice = '';
    clearTimeout(stallTimer);
    clearWords();
    $('seed-backup-input').value = reentryDraft = reentryMiss = '';
    $('passphrase').value = $('confirm').value = '';
    el('m10-restore-words').value = el('m10-restore-list').value = '';
    render({ state: 'lost' });
    $('loading').hidden = false;
    setLoadingText('The app could not load. Check your connection, then retry.');
    loadRetry.hidden = false;
    show('failed', `Background worker unavailable: ${event.message ?? 'the worker did not load'}. Your saved vault data stays in this browser — retry to reopen it locked.`);
  };
  watchWorker();
};
loadRetry.addEventListener('click', () => {
  // Nothing was opened or is abandoned mid-write that the next open does not recover.
  const previous = worker;
  worker = undefined;
  previous?.terminate();
  start();
});
el('m10-reload').addEventListener('click', () => location.reload());

// Retirement acknowledges only after a begun append and secret disposal finish.
const RETIRE_EXPLANATION_MS = 5000;
const lock = () => {
  resetRelaySession();
  const previous = worker;
  if (!previous) return;
  worker = undefined;
  // The worker is told first: no fault in the page's own clearing may leave the vault open.
  const timer = setTimeout(() => {
    if (!worker) $('store-explanation').textContent = 'Still locking while the worker finishes a write. You can reload or close the page to stop it and recover at the next unlock.';
  }, RETIRE_EXPLANATION_MS);
  previous.addEventListener('message', ({data}) => {
    if (data?.runtime_retired === true) {
      clearTimeout(timer);
      previous.terminate();
      if (!worker) start();
    }
  });
  previous.postMessage({retire_runtime: true});
  clearWords();
  clearPocInputs();
  $('seed-backup-input').value = reentryDraft = reentryMiss = '';
  redisplay = false;
  dropRecovery();
  unlockNotice = '';
  hidePassphrases();
  $('passphrase').value = '';
  $('confirm').value = '';
  el('m10-restore-words').value = el('m10-restore-list').value = '';
  clearServerList();
  render({state: 'locking'});
};
const updateTaskPresence = () => worker?.postMessage({task_presence: {
  visible: document.visibilityState === 'visible', online: navigator.onLine,
}});
document.addEventListener('visibilitychange', () => {
  updateTaskPresence();
  const hidden = document.visibilityState === 'hidden';
  if (hidden) interruptFileDownloads();
  if (hidden && (taskHistory || purchaseHistory || taskDetails.size || taskKeyDetails.size || endedSessions.size || deliveryDetails.entry.size || deliveryDetails.commands.size)) { clearDetails(); render(taskDetailsStore, true); }
  if (hidden && ceremony) { lock(); return; }
  worker?.postMessage({ lifecycle: hidden ? 'hidden' : 'visible' });
});
document.addEventListener('freeze', () => {
  worker?.postMessage({task_presence: {visible: false, online: navigator.onLine}});
  interruptFileDownloads();
  suspended = true;
  if (taskHistory || purchaseHistory || taskDetails.size || taskKeyDetails.size || endedSessions.size || deliveryDetails.entry.size || deliveryDetails.commands.size) { clearDetails(); render(taskDetailsStore, true); }
  if (ceremony) { lock(); return; }
  worker?.postMessage({ lifecycle: 'freeze' });
});
document.addEventListener('resume', () => {
  updateTaskPresence();
  if (suspended) { suspended = false; worker?.postMessage({ lifecycle: 'resume' }); }
});
addEventListener('pagehide', lock);
addEventListener('online', updateTaskPresence);
addEventListener('offline', updateTaskPresence);
addEventListener('online', () => { renderOffline(); releaseHeld(); });
addEventListener('offline', () => { renderOffline(); heldReleasing.clear(); });
renderOffline();
addEventListener('pageshow', (event) => {
  if (event.persisted) lock();
  updateTaskPresence();
});
$('lock').addEventListener('click', lock);

let weakPassphrase = true;
const send = (kind) => {
  if (kind === 'unlock') {
    unlockPageMarks = { pressed: unlockNow(), rendering: false, cards_ms: 0, cards: 0, card_nodes: 0 };
    delete $('store').dataset.unlockTimings;
    delete $('store').dataset.unlockWorkerTimings;
    delete $('store').dataset.unlockPageTimings;
  }
  const passphrase = $('passphrase');
  const confirm = $('confirm');
  const differ = kind !== 'unlock' && passphrase.value !== '' && passphrase.value !== confirm.value;
  const bytes = differ ? null : new TextEncoder().encode(passphrase.value);
  hidePassphrases();
  // Only the answer is kept, never the length: a balance asks for care under a weak passphrase.
  weakPassphrase = [...passphrase.value].length < 16;
  if (kind === 'restore') {
    // The typed words, list and passphrase stay in their fields until the restore succeeds, so a
    // mistyped word costs one correction and not the whole form.
    const words = el('m10-restore-words');
    words.value = normalizeWords(words.value);
    if (differ) {
      render({ state: 'none', error: 'The two passphrases differ.' });
      return;
    }
    const wordBytes = new TextEncoder().encode(words.value);
    requestPersistence();
    render({ state: 'working' });
    worker.postMessage({ restore: { words: wordBytes, list: el('m10-restore-list').value.replace(/\s+/g, ''), passphrase: bytes } },
      [wordBytes.buffer, bytes.buffer]);
    return;
  }
  passphrase.value = '';
  confirm.value = '';
  if (differ) {
    render({ state: 'none', error: 'The two passphrases differ.' });
    return;
  }
  // Ask within the Create/Unlock gesture, before posting the store operation.
  requestPersistence();
  const operation = kind === 'unlock' && redisplay ? 'seed_backup_redisplay' : kind;
  redisplay = false;
  if (recovering) {
    // The fresh worker has not reported its locked store yet: this press is sent when it does.
    recovering.pending?.bytes.fill(0);
    recovering.pending = { operation, bytes };
    unlockNotice = '';
    render({ state: 'working' });
    return;
  }
  unlockNotice = '';
  render({ state: 'working' });
  worker.redisplayAttempt = operation === 'seed_backup_redisplay';
  worker.postMessage({ [operation]: bytes }, [bytes.buffer]);
};
$('create').addEventListener('click', () => send('create'));
el('m10-restore-submit').addEventListener('click', () => send('restore'));
$('unlock').addEventListener('click', () => send('unlock'));
for (const button of document.querySelectorAll('button[data-reveal]')) {
  button.addEventListener('click', () => setReveal(button, button.getAttribute('aria-pressed') !== 'true'));
}
for (const mode of ['create', 'restore']) {
  el(`m10-mode-${mode}`).addEventListener('click', () => {
    vaultMode = mode;
    render({ state: 'none' });
    (mode === 'restore' ? el('m10-restore-words') : $('passphrase')).focus();
  });
}
el('welcome-start').addEventListener('click', () => workspace.leaveWelcome());
el('welcome-restore').addEventListener('click', () => {
  workspace.leaveWelcome();
  if ($('store').dataset.state === 'none') el('m10-mode-restore').click();
  else restoreWanted = true;
});
// The price the project relay asks as this version is published; the order review shows the live one.
if (publisherRelay) el('welcome-relay-price').textContent = '5,000 sats for 30 days, for up to 4 rented servers';
el('m10-start-over').addEventListener('click', () => {
  el('m10-start-over').hidden = true;
  el('m10-erase-confirm').hidden = false;
  el('m10-erase-cancel').focus();
});
el('m10-erase-cancel').addEventListener('click', () => {
  el('m10-start-over').hidden = false;
  el('m10-erase-confirm').hidden = true;
  el('m10-start-over').focus();
});
el('m10-erase').addEventListener('click', () => {
  if (!worker || recovering || !['locked', 'refused'].includes($('store').dataset.state)) return;
  el('m10-erase').disabled = true;
  el('m10-erase-status').textContent = '';
  worker.postMessage({ erase_vault: true });
});
function renderServerList(list) {
  clearServerList();
  if (typeof list.code !== 'string' || !Array.isArray(list.servers)) {
    el('m10-export-status').textContent = typeof list.refused === 'string' ? list.refused : 'The server list is unavailable right now. Try again.';
    return;
  }
  const active = list.servers.filter(server => server.state === 'active');
  if (!active.length) {
    el('m10-export-status').textContent = 'There is no server to list yet. Add a server first.';
    return;
  }
  for (const server of list.servers) {
    const row = document.createElement('li');
    row.textContent = `${server.machine} · ${server.user}@${server.host}:${server.port}`;
    if (server.state !== 'active') row.textContent += ' · no longer used';
    el('m10-export-summary').append(row);
  }
  el('m10-export-code').value = list.code;
  el('m10-export-result').hidden = false;
  el('m10-export-status').textContent = `${active.length} server${active.length === 1 ? '' : 's'} in this list. Copy it and keep it with your recovery words in mind: both are needed.`;
  workspace.exported(active.map(server => server.machine), passStamp(renderedReport));
}
el('m10-export-button').addEventListener('click', () => {
  el('m10-export-status').textContent = 'Preparing the server list…';
  worker.postMessage({ server_list: true });
});
el('m10-export-open').addEventListener('click', () => {
  el('m4-vault-options').open = true;
  el('m10-export-button').click();
  el('m10-export-title').scrollIntoView({block: 'start'});
});
el('m10-export-copy').addEventListener('click', async () => {
  const code = el('m10-export-code');
  try {
    await navigator.clipboard.writeText(code.value);
    el('m10-export-status').textContent = 'Server list copied.';
  } catch {
    code.focus();
    code.select();
    el('m10-export-status').textContent = 'Copy the selected code.';
  }
});
$('passphrase').addEventListener('input', () => updateCreatePassphrase($('store').dataset.state));
$('passphrase').addEventListener('keydown', event => {
  if (event.key !== 'Enter' || event.isComposing) return;
  if (!$('unlock').hidden && !$('unlock').disabled) {
    event.preventDefault();
    $('unlock').click();
  } else if (!$('create').hidden || !el('m10-restore-submit').hidden) {
    event.preventDefault();
    if ($('passphrase').value !== '') $('confirm').focus();
  }
});
$('confirm').addEventListener('keydown', event => {
  const button = $('create').hidden ? el('m10-restore-submit') : $('create');
  if (event.key !== 'Enter' || event.isComposing || button.hidden || button.disabled) return;
  event.preventDefault();
  button.click();
});

$('redisplay').addEventListener('click', () => {
  lock();
  redisplay = true;
});
$('seed-backup-answer').addEventListener('click', () => {
  clearWords();
  worker.postMessage({ seed_backup_answer: true });
});
$('seed-backup-check').addEventListener('click', () => {
  const field = $('seed-backup-input');
  reentryDraft = normalizeWords(field.value);
  reentryMiss = '';
  const bytes = new TextEncoder().encode(reentryDraft);
  field.value = '';
  worker.postMessage({ seed_backup_reentry: bytes }, [bytes.buffer]);
});
$('seed-backup-skip').addEventListener('click', () => {
  $('seed-backup-input').value = reentryDraft = reentryMiss = '';
  worker.postMessage({ seed_backup_skip: true });
});

// STA-23: request on every load unless already granted, and again in Create/Unlock.
const persist = $('persist');
// Only the most recently started request may draw the line; an older answer arriving late is dropped.
let persistGeneration = 0;
// A refusal carries its own re-check: the press asks the browser again inside the gesture, as Create and Unlock do.
const persistCheck = document.createElement('button');
persistCheck.type = 'button';
persistCheck.dataset.persistCheck = '';
persistCheck.textContent = 'Check again';
persistCheck.addEventListener('click', () => requestPersistence());
const renderPersistence = (generation, granted) => {
  if (generation !== persistGeneration) return;
  persist.dataset.state = granted ? 'granted' : 'refused';
  persist.textContent = granted
    ? "Your browser has agreed to keep Farseed's data on this phone. It can still be lost if the phone is lost or reset, or its browser data is cleared."
    : "Your browser hasn't promised to keep Farseed's data on this phone. If the phone runs short of space, your browser may delete it, and with it your AI credit and your provider account. Your machines would keep running, but this page could no longer reach them. Bookmark this page or add it to your home screen, then press Check again: on the Android phones we tested, a bookmark was enough for the browser to agree to keep the data. ";
  if (!granted) persist.append(persistCheck);
  // A refusal stays in view on the home screen (STA-23: visibly report a refusal); the granted line sits in Vault settings.
  const fold = document.getElementById('m4-vault-options');
  if (granted) fold.append(persist);
  else fold.before(persist);
};
const request = async () => {
  try {
    return (await navigator.storage.persisted()) || (await navigator.storage.persist());
  } catch {
    return false;
  }
};
const loadGeneration = ++persistGeneration;
request().then(granted => renderPersistence(loadGeneration, granted));
// Coming back to the page after a refusal (another app or tab, for example after bookmarking) asks again.
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState !== 'visible' || persist.dataset.state !== 'refused') return;
  const generation = ++persistGeneration;
  request().then(granted => renderPersistence(generation, granted));
});
const requestPersistence = async () => {
  const generation = ++persistGeneration;
  let granted = false;
  try {
    // Do not await persisted() first: persist() must start in the gesture.
    granted = await navigator.storage.persist();
  } catch { /* An unavailable persistence API is also a refusal. */ }
  renderPersistence(generation, granted);
};

start();
// The engine takes seconds to load. A browser that holds no vault shows the welcome meanwhile; any
// other answer waits for the engine, which alone reads the vault.
navigator.storage?.getDirectory?.()
  .then(root => root.getDirectoryHandle('tau-web-store'))
  .catch(error => { if (error?.name === 'NotFoundError') workspace.noVault(); });
