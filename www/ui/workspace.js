import {goalText, tools} from './goals.js';
import {provenTools, toolStates} from './recipes.js';
import {connectionProblem, pairCommand, parsePairingCode} from './pairing.js';

const id = name => document.getElementById(name);
const tau = name => id('tau-' + name);

function appendText(parent, tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  parent.append(node);
  return node;
}

function pill(node, text, tone) {
  node.classList.add('pill');
  node.textContent = text;
  node.dataset.tone = tone;
}

function setupTheme() {
  const root = document.documentElement;
  const button = id('m2-theme');
  try {
    if (localStorage.getItem('farseed-theme') === 'light') root.dataset.theme = 'light';
  } catch { /* Theme can still be changed for this page. */ }
  const label = () => {
    const next = root.dataset.theme === 'light' ? 'dark' : 'light';
    button.setAttribute('aria-label', `Switch to ${next} theme`);
    return next;
  };
  button.addEventListener('click', () => {
    root.dataset.theme = label();
    try { localStorage.setItem('farseed-theme', root.dataset.theme); } catch { /* Keep this page's theme. */ }
    label();
  });
  label();
}

const rentSteps = ['rent-server', 'rent-confirm', 'rent-pay', 'ai-credit', 'installing'];
const pairSteps = ['pair-connect', 'pair-confirm', 'pair-goal'];
const waitingStates = ['suspended', 'reconciling'];
export const creditInvoicePending = invoice => Boolean(invoice && !['paid', 'expired_unpaid', 'abandoned'].includes(invoice.outcome));
export const creditUsdPerSat = credit => {
  const rate = credit?.last_topup?.usd / credit?.last_topup?.sat;
  return Number.isFinite(rate) && rate > 0 ? rate : null;
};

export function createWorkspace({refresh, newestFirst, checksPassed, openFold}) {
  const body = document.body;
  const regions = [...document.querySelectorAll('[data-on]')].map(node => [node, node.dataset.on.split(' ')]);
  const checkboxes = [...document.querySelectorAll('[name="bundle-tool"]')];
  const custom = id('m2-custom-goal');
  const pairingCode = tau('poc-pairing-code');
  const pairingStatus = id('m2-pair-status');
  const pairingForm = tau('poc-target-form');
  const pairName = tau('poc-machine');
  const pairRelay = id('m7-pair-relay');
  const pairTarget = id('m7-pair-target');
  const bundleDialog = id('m2-customize');
  let report = {};
  let ready = false;
  let ceremony = false;
  let view = 'home';
  let machine;
  let path;
  let draft;
  let startAttempt;
  let enrollment;
  let reviewRequested = false;
  let reopening = true;
  let topUp = false;
  let topUpBaseline = 0;
  let restoringInference = false;
  let catalogueRequested = false;
  let startFrom = 'home';
  let activeSessionIdentity;
  let stickyAction;
  let approvalVisible = false;
  let listSignature;
  let offersSignature;
  let relayBeforeCode;

  const selectTools = () => tools.filter(tool => checkboxes.some(box => box.value === tool.id && box.checked));
  const draftGoal = () => draft && goalText(draft.action, draft.tools, draft.extra);
  const funded = () => report.credit?.can_start || report.poc_configuration?.key_set;
  const waiting = () => waitingStates.includes(report.lifecycle_state);
  const purchase = () => report.procurement ?? {};
  const purchaseOpen = () => Boolean(purchase().phase && purchase().phase !== 'handed_off');
  const targets = () => report.poc_targets ?? [];
  const target = name => targets().find(item => item.machine === name);
  const rented = name => (purchase().phase === 'handed_off' && purchase().machine === name)
    || report.setup?.some(item => item.completed_purchase && item.entry?.machine === name);
  const work = name => {
    const session = report.sessions?.find(item => item.session_state !== 'ended' && item.bound_set?.includes(name));
    const tasks = (report.tasks ?? []).filter(task => task.machine === name && !task.ai_key_renewal).sort(newestFirst);
    const task = session ? tasks.find(task => task.start_session === session.identity) : tasks[0];
    return {session, task, tasks};
  };

  function workOutcome(name) {
    if (name === undefined) return {};
    const {session, task, tasks} = work(name);
    if (startAttempt?.machine === name) {
      return {session, task: tasks.find(task => task.start_session && task.start_session === startAttempt.session)};
    }
    if (session) {
      return {session, task: tasks.find(task => !task.summary && task.start_session === session.identity) ?? task};
    }
    return {task: draft?.machine === name ? undefined : task ?? target(name)?.latest_work};
  }

  function go(next) {
    view = next;
    refresh();
  }

  function setGoal(action) {
    startAttempt = undefined;
    draft = {action, machine, tools: selectTools(), extra: custom.value.trim()};
  }

  function prepareWork() {
    go(funded() || work(machine).session ? 'installing' : 'ai-credit');
  }

  function showServer(name) {
    machine = name;
    draft = undefined;
    startAttempt = undefined;
    topUp = false;
    restoringInference = false;
    if (purchaseOpen() && purchase().machine === name) {
      path = 'rent';
      go(purchase().phase === 'terms_changed' ? 'rent-confirm' : 'rent-pay');
      return;
    }
    const {session, task} = work(name);
    path = undefined;
    if (session && !task?.verdict) {
      go('installing');
    } else go('machine-detail');
  }

  function needsInitialGoal() {
    const server = target(machine);
    const {session, task} = work(machine);
    return Boolean(server && !session && !task && !server.latest_work);
  }

  const backTo = {
    'add-server': 'home', 'rent-confirm': 'rent-server', 'rent-pay': 'home',
    'pair-confirm': 'pair-connect', 'pair-goal': 'home', 'machine-detail': 'home',
  };
  function backScreen() {
    if (view === 'rent-server' || view === 'pair-connect') return startFrom;
    if (view === 'rent-confirm' && purchaseOpen()) return 'home';
    if (view === 'ai-credit' && restoringInference) return 'installing';
    if (view === 'ai-credit' && path === 'pair') return 'pair-goal';
    if (['ai-credit', 'installing', 'ready'].includes(view)) return path ? 'home' : 'machine-detail';
    return backTo[view];
  }

  function start(next) {
    if (!ready) return;
    startFrom = view;
    machine = undefined;
    draft = undefined;
    startAttempt = undefined;
    topUp = false;
    restoringInference = false;
    path = next;
    if (next === 'pair') {
      document.querySelector('[name="pair-goal"][value="bundle"]').checked = true;
      const relay = relayBeforeCode ?? tau('poc-relay').value;
      relayBeforeCode = undefined;
      pairingForm.reset();
      tau('poc-relay').value = pairRelay.value = relay;
      clearPairing();
      showPairCommand();
      updatePairAccess();
      go('pair-connect');
    } else if (purchaseOpen()) showServer(purchase().machine);
    else {
      catalogueRequested = false;
      tau('provider-class').value = '';
      go('rent-server');
    }
  }

  id('m4-back').addEventListener('click', () => {
    const next = backScreen();
    if (view === 'rent-confirm' && !purchaseOpen()) catalogueRequested = true;
    if (view === 'ai-credit') { topUp = false; topUpBaseline = 0; restoringInference = false; }
    go(next);
  });
  id('m4-add').addEventListener('click', () => go('add-server'));
  id('m2-new').addEventListener('click', () => start('rent'));
  id('m2-existing').addEventListener('click', () => start('pair'));
  id('m4-edit-bundle').addEventListener('click', () => bundleDialog.showModal());
  id('m4-open-server').addEventListener('click', () => showServer(machine));
  id('m2-continue').addEventListener('click', () => {
    draft = undefined;
    startAttempt = undefined;
    if (needsInitialGoal()) {
      path = rented(machine) ? 'rent' : 'pair';
      if (path === 'pair') {
        go('pair-goal');
        return;
      }
      setGoal('bundle');
    }
    prepareWork();
  });
  id('m4-top-up').addEventListener('click', () => {
    topUp = true;
    topUpBaseline = (report.credit?.invoices ?? []).filter(item => item.outcome === 'paid').length;
    go('ai-credit');
  });
  id('m4-restore-inference').addEventListener('click', () => {
    restoringInference = true;
    go('ai-credit');
    openFold?.('credit', true);
  });
  id('m4-credit-continue').addEventListener('click', () => {
    const next = topUp ? 'machine-detail' : 'installing';
    topUp = false;
    topUpBaseline = 0;
    restoringInference = false;
    go(next);
  });
  id('m4-pair-goal-next').addEventListener('click', () => {
    setGoal(document.querySelector('[name="pair-goal"]:checked').value);
    if (draft.action === 'bundle') {
      draft.tools = tools;
      draft.extra = '';
    }
    prepareWork();
  });
  document.querySelectorAll('[data-maintenance]').forEach(button => button.addEventListener('click', () => {
    if (!ready || !target(machine) || work(machine).session) return;
    const action = button.dataset.maintenance;
    if (action === 'bundle') {
      bundleDialog.showModal();
      bundleDialog.addEventListener('close', () => {
        if (bundleDialog.returnValue !== 'apply' || !ready) return;
        setGoal('manage');
        prepareWork();
      }, {once: true});
    } else {
      setGoal(action);
      prepareWork();
    }
  }));
  bundleDialog.addEventListener('cancel', () => { bundleDialog.returnValue = ''; });
  for (const box of checkboxes) box.addEventListener('change', () => {
    const empty = !selectTools().length;
    if (empty) box.checked = true;
    id('m2-bundle-notice').textContent = empty ? 'Keep at least one tool selected.' : '';
    renderBundle();
  });

  async function copy(text, status, fallback) {
    try {
      await navigator.clipboard.writeText(text);
      if (ready) status.textContent = 'Copied.';
    } catch {
      if (ready) status.textContent = fallback;
    }
  }
  const chosenCommand = () => pairCommand(document.querySelector('[name="pair-reach"]:checked').value === 'nat' &&
    {relay: pairRelay.value, target: pairTarget.value});
  function showPairCommand() {
    const nat = document.querySelector('[name="pair-reach"]:checked').value === 'nat';
    for (const node of document.querySelectorAll('[data-behind-nat]')) node.hidden = !nat;
    id('m2-pair-command').textContent = chosenCommand().text;
    id('m2-pair-copy-status').textContent = '';
  }
  for (const field of [...document.querySelectorAll('[name="pair-reach"]'), pairRelay, pairTarget]) field.addEventListener('input', showPairCommand);
  id('m2-copy-pair-command').addEventListener('click', () => {
    const {text, missing} = chosenCommand();
    if (missing) id('m2-pair-copy-status').textContent = missing;
    else copy(text, id('m2-pair-copy-status'), 'Select and copy the command above.');
  });
  const pairValue = field => tau('poc-' + field).value;
  const connectionSummary = () => `${pairValue('user')}@${pairValue('host')}:${pairValue('port')}\n${pairValue('pin')}`;
  id('m2-copy-connection').addEventListener('click', () => {
    copy(connectionSummary(), id('m2-copy-status'), 'Select and copy the connection details above.');
  });
  function updatePairAccess() {
    const access = id('m4-ssh-access');
    const host = pairingCode.value.trim() && pairingCode.validity.valid ? id('m4-pair-access') : id('m4-pair-manual');
    if (access.parentElement !== host) host.append(access);
  }
  // A pairing code that names its relay is shown in full before Continue.
  function showPairSummary(fields) {
    const summary = id('m7-pair-summary');
    summary.hidden = fields?.relay === undefined;
    id('m7-pair-steps').hidden = !summary.hidden;
    const values = summary.hidden ? [] : [`${fields.host}:${fields.port}`, fields.user, fields.pin, fields.relay];
    summary.querySelectorAll('dd').forEach((node, index) => { node.textContent = values[index] ?? ''; });
  }
  function clearPairing() {
    showPairSummary();
    pairingCode.setCustomValidity('');
    pairName.setCustomValidity('');
    pairingStatus.textContent = '';
    id('m2-pair-copy-status').textContent = '';
    id('m2-copy-status').textContent = '';
    id('m4-pair-error').textContent = '';
  }
  pairingCode.addEventListener('input', () => {
    clearPairing();
    try {
      const fields = pairingCode.value.trim() ? parsePairingCode(pairingCode.value) : {};
      // A code naming its own relay replaces the relay field until a code without one, or none, restores it.
      if (fields.relay !== undefined) relayBeforeCode ??= tau('poc-relay').value;
      else if (relayBeforeCode !== undefined) [tau('poc-relay').value, relayBeforeCode] = [relayBeforeCode, undefined];
      for (const [field, value] of Object.entries(fields)) tau('poc-' + field).value = value;
      tau('poc-approve-existing').checked = tau('poc-approve-access').checked = false;
      showPairSummary(fields);
    } catch {
      const message = 'Check the pairing code or clear it to enter the details manually.';
      pairingCode.setCustomValidity(message);
      pairingStatus.textContent = message;
    } finally {
      updatePairAccess();
    }
  });
  pairName.addEventListener('input', () => pairName.setCustomValidity(''));
  id('m4-pair-next').addEventListener('click', () => {
    const invalid = [pairingCode, ...['host', 'port', 'user', 'pin', 'relay', 'elevation'].map(field => tau('poc-' + field))]
      .find(field => !field.checkValidity());
    if (invalid) {
      invalid.reportValidity();
      return;
    }
    go('pair-confirm');
  });
  pairingForm.addEventListener('keydown', event => {
    if (view === 'pair-connect' && event.key === 'Enter' && event.target instanceof HTMLInputElement) {
      event.preventDefault();
      if (![pairRelay, pairTarget].includes(event.target)) id('m4-pair-next').click();
    }
  });
  const syncAudiences = ['poc', 'provider'].map(prefix => {
    const select = tau(prefix + '-class');
    const form = prefix === 'poc' ? pairingForm : tau('provider-approval-form');
    const radios = [...document.querySelectorAll(`[name="${prefix}-audience"]`)];
    const sync = () => radios.forEach(radio => {
      radio.checked = radio.value === (select.value === 'yes' ? 'not_sure' : select.value);
      radio.disabled = select.disabled;
    });
    select.addEventListener('input', sync);
    select.addEventListener('change', sync);
    // The worker and fixture drivers still use the select's three canonical answers.
    for (const radio of radios) radio.addEventListener('change', () => { select.value = radio.value; });
    form.addEventListener('submit', sync);
    form.addEventListener('click', event => {
      if (event.target.matches('button[type="submit"]')) sync();
    }, true);
    select.addEventListener('invalid', event => {
      event.preventDefault();
      select.closest('fieldset').querySelector('[role="status"]').textContent = 'Choose who will use this server.';
      radios[0].focus();
    });
    for (const radio of radios) radio.addEventListener('change', () => {
      select.closest('fieldset').querySelector('[role="status"]').textContent = '';
    });
    return sync;
  });
  document.addEventListener('invalid', event => {
    for (let fold = event.target.closest('details'); fold; fold = fold.parentElement.closest('details')) fold.open = true;
  }, true);

  const creditAmount = tau('credit-amount');
  const setCreditAmount = () => {
    const amount = Number(document.querySelector('[name="credit-preset"]:checked')?.value);
    // Before the first top-up only the sat amount is known. The presets are estimates.
    const sat = Math.round(amount / (creditUsdPerSat(report.credit) ?? 1 / 1600));
    creditAmount.value = Math.min(Number(creditAmount.max), Math.max(Number(creditAmount.min), sat));
    creditAmount.dispatchEvent(new Event('input', {bubbles: true}));
  };
  document.querySelectorAll('[name="credit-preset"]').forEach(radio => radio.addEventListener('change', setCreditAmount));
  setupTheme();

  function sync(store, seedCeremony) {
    report = store;
    ceremony = Boolean(seedCeremony);
    ready = store.state === 'unlocked' && !ceremony;
    if (!ready) {
      bundleDialog.close();
      if (store.state !== 'unlocked') {
        reopening = true;
        view = 'home';
        path = undefined;
        machine = undefined;
        draft = undefined;
        startAttempt = undefined;
        enrollment = undefined;
        activeSessionIdentity = undefined;
        reviewRequested = false;
        topUp = false;
        topUpBaseline = 0;
        restoringInference = false;
        custom.value = '';
        pairingCode.value = '';
        clearPairing();
        updatePairAccess();
      }
      return;
    }

    if (enrollment && target(enrollment)) {
      machine = enrollment;
      enrollment = undefined;
      pairingCode.value = '';
      clearPairing();
      updatePairAccess();
      view = 'pair-goal';
    }
    if (store.page_error_step === 'machine' && (store.error || store.store_error)) enrollment = undefined;
    if (reviewRequested && store.provider_selection_reviewed) {
      reviewRequested = false;
      view = 'rent-confirm';
    }
    if (store.page_error_step === 'machine' && (store.error || store.store_error)) reviewRequested = false;
    if (!waiting()) {
      const active = store.sessions?.find(session => session.session_state !== 'ended' && session.bound_set?.length === 1);
      if (reopening && purchaseOpen() && view === 'home') {
        path = 'rent';
        machine = purchase().machine;
        view = purchase().phase === 'terms_changed' ? 'rent-confirm' : 'rent-pay';
      } else if (active && view === 'home' && active.identity !== activeSessionIdentity) {
        machine = active.bound_set[0];
        view = 'installing';
      }
      activeSessionIdentity = active?.identity;
      reopening = false;
    }
    if (path === 'rent' && ['rent-confirm', 'rent-pay'].includes(view)) {
      if (purchaseOpen()) {
        machine = purchase().machine;
        if (draft) draft.machine = machine;
        view = purchase().phase === 'terms_changed' ? 'rent-confirm' : 'rent-pay';
      } else if (view === 'rent-pay') {
        if (purchase().phase === 'handed_off' && purchase().machine) {
          machine = purchase().machine;
          draft ??= {action: 'bundle', machine, tools: selectTools(), extra: custom.value.trim()};
          view = funded() ? 'installing' : 'ai-credit';
        } else {
          catalogueRequested = false;
          view = 'rent-server';
        }
      }
    }
    const {session} = work(machine);
    if (startAttempt && startAttempt.machine === machine && session?.bound_set.length === 1 &&
        !startAttempt.session && !startAttempt.previous.has(session.identity)) {
      startAttempt.session = session.identity;
    }
    if (restoringInference && !session) restoringInference = false;
    const inferenceRestored = report.poc_configuration?.key_set || (session?.credit_backed && report.credit?.can_start);
    if (view === 'ai-credit' && !topUp && (restoringInference ? inferenceRestored : funded())) {
      restoringInference = false;
      view = 'installing';
    }
    if (view === 'installing' && workOutcome(machine).task?.verdict?.startsWith('Delivered (')) {
      view = 'ready';
    }
  }

  function updateOffers() {
    const select = tau('provider-offer');
    const slot = id('m4-offer-cards');
    const options = [...select.options].filter(option => option.value && !option.disabled);
    const signature = JSON.stringify(options.map(option => [option.value, option.dataset.title ?? option.text, option.dataset.price ?? '', option.dataset.meta ?? '', option.disabled]));
    if (signature !== offersSignature) {
      offersSignature = signature;
      slot.replaceChildren();
      for (const option of options) {
        const button = appendText(slot, 'button', '');
        button.className = 'action-card';
        button.type = 'button';
        button.value = option.value;
        button.disabled = option.disabled;
        const head = appendText(button, 'strong', '');
        appendText(head, 'span', option.dataset.title || option.text);
        if (option.dataset.price) pill(appendText(head, 'span', ''), option.dataset.price, 'ok');
        if (option.dataset.meta) appendText(button, 'span', option.dataset.meta);
        button.addEventListener('click', () => {
          select.value = button.value;
          select.dispatchEvent(new Event('input', {bubbles: true}));
        });
      }
    }
    for (const button of slot.children) {
      button.disabled = select.disabled || Boolean(options.find(option => option.value === button.value)?.disabled);
      button.setAttribute('aria-pressed', String(button.value === select.value));
    }
    if (view === 'rent-server' && !catalogueRequested && !options.length && !waiting() &&
        !tau('provider-catalogue').disabled && !tau('provider-catalogue').hidden) {
      catalogueRequested = true;
      tau('provider-catalogue').click();
    }
  }
  tau('provider-offer').addEventListener('input', updateOffers);

  function renderBundle() {
    const selected = selectTools();
    id('m4-bundle-summary').textContent = selected[0]?.id === 'hermes'
      ? ['Hermes (default)', selected.length > 1 && `${selected.length - 1} more tools`].filter(Boolean).join(' + ')
      : selected.map(tool => tool.name).join(', ');
  }

  function serverStatus(name) {
    const {session, task} = work(name);
    const verdict = task?.verdict ?? (!session ? target(name)?.latest_work?.verdict : undefined);
    if (purchaseOpen() && (purchase().machine === name || !name)) return ['Purchase in progress', 'warn'];
    if (session && task?.status === 'paused' && !verdict) return ['Paused', 'warn'];
    if (session && !verdict) return ['Working', 'rec'];
    if (verdict?.startsWith('Delivered (')) return ['Healthy', 'ok'];
    if (verdict) return ['Needs attention', 'warn'];
    return ['Setup pending', 'warn'];
  }

  function renderServers() {
    const names = new Set([
      ...(report.setup ?? []).map(row => row.entry?.machine),
      ...targets().map(row => row.machine),
      ...(purchaseOpen() ? [purchase().machine ?? ''] : []),
    ].filter(name => name !== undefined));
    const rows = [...names].map(name => {
      const server = target(name);
      const count = provenTools(work(name).tasks, checksPassed).length;
      return [name, server?.host, count, serverStatus(name)];
    });
    const signature = JSON.stringify(rows);
    if (listSignature !== signature) {
      listSignature = signature;
      const slot = id('m2-home-machines');
      const focused = slot.contains(document.activeElement) ? document.activeElement.dataset.machineName : null;
      slot.replaceChildren();
      for (const [name, host, count, [text, tone]] of rows) {
        const button = appendText(slot, 'button', '');
        button.type = 'button';
        button.className = 'action-card';
        button.dataset.machineName = name;
        const line = appendText(button, 'strong', name || 'Continue server purchase');
        pill(appendText(line, 'span', ''), text, tone);
        if (host) appendText(button, 'span', `${host} · ${count} AI tools verified`);
        button.addEventListener('click', () => {
          if (name) showServer(name);
          else { path = 'rent'; go('rent-pay'); }
        });
        if (focused === name) button.focus({preventScroll: true});
      }
    }
    id('m4-empty-hero').hidden = Boolean(rows.length);
    id('m4-server-choices').hidden = view === 'home' && Boolean(rows.length);
    id('m2-home-machines-card').hidden = !rows.length;
  }

  function renderDashboard() {
    const server = target(machine);
    const {session, task, tasks} = work(machine);
    const outcome = task ?? server?.latest_work;
    const [status, tone] = serverStatus(machine);
    id('m2-machine-name').textContent = machine ?? '';
    id('m2-machine-summary').textContent = server ? `${server.host} · ${server.user}` : '';
    id('m2-machine-live').textContent = status;
    id('m2-machine-live').dataset.tone = tone;
    const latest = id('m2-machine-latest');
    latest.textContent = outcome?.verdict ? `Latest check · ${outcome.verdict}` : '';
    latest.hidden = !latest.textContent;
    id('m4-server-connection').textContent = server ? `Host: ${server.host}:${server.port}\nTrusted Ed25519 fingerprint: ${server.pin}` : '';
    const initial = needsInitialGoal();
    const resume = id('m2-continue');
    resume.hidden = !session && !outcome && !initial;
    resume.textContent = initial ? 'Continue setup' : session ? 'Open work session' : 'See last result';
    id('m4-dashboard-logs').closest('details').hidden = !server && !outcome;
    id('m2-active-work').textContent = session ? 'End the open session before starting a different goal.' : '';
    const repair = document.querySelector('[data-maintenance="repair"]');
    const health = document.querySelector('[data-maintenance="health"]');
    const needsRepair = tone === 'warn' && Boolean(outcome?.verdict);
    repair.textContent = needsRepair ? 'Diagnose & fix problem' : 'Fix a problem';
    const maintenance = Boolean(server && !initial && !session);
    for (const button of document.querySelectorAll('[data-maintenance]')) {
      button.hidden = !maintenance || (button === health && needsRepair);
      button.disabled = !maintenance;
    }
    const slot = id('m2-machine-tools');
    slot.replaceChildren();
    for (const tool of toolStates(tasks, checksPassed)) {
      const [text, tone, verified] = ({
        service: ['Running · verified', 'ok', 'service'], cli: ['Installed · verified', 'ok', 'cli'], failed: ['Check failed', 'warn', ''],
      })[tool.how] ?? ['Not yet verified', '', ''];
      const row = appendText(slot, 'li', tool.name);
      row.dataset.tool = tool.id;
      row.dataset.verified = verified;
      pill(appendText(row, 'span', ''), text, tone);
    }
    if (initial || session) return resume;
    if (maintenance) return needsRepair ? repair : health;
  }

  // Why the server could not be reached and what to do next, above the task's own details.
  function renderConnectionHelp(problem) {
    const help = id('m7-connection-help');
    const signature = problem ? JSON.stringify(problem) : '';
    help.hidden = !problem;
    if (help.dataset.shown === signature) return;
    help.dataset.shown = signature;
    help.replaceChildren();
    if (!problem) return;
    appendText(help, 'h2', problem.text);
    const steps = appendText(help, 'ol', '');
    for (const step of problem.steps) appendText(steps, 'li', step);
    if (problem.check) {
      const link = appendText(help, 'a', 'Open the relay check');
      link.dataset.relayCheck = '';
      link.href = problem.check;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
    }
  }

  function renderWork() {
    const {session, task: latest} = workOutcome(machine);
    const passed = latest?.verdict?.startsWith('Delivered (');
    id('installing-title').textContent = ({
      repair: 'Diagnose & repair', health: 'Check server health', manage: 'Manage tools',
    })[draft?.action] ?? 'Setting up your server';
    const inferenceReady = report.poc_configuration?.key_set || (session?.credit_backed && report.credit?.can_start);
    id('m4-restore-inference').hidden = !session || inferenceReady;
    id('m2-plan-approvals').textContent = waiting() ? 'Checking saved work after an interruption…'
      : machine ? machine : '';
    const goal = session?.goal?.text ?? draftGoal() ?? latest?.goal;
    id('m2-plan-goal').hidden = !goal;
    id('m2-goal-text').textContent = typeof goal === 'string' ? goal : '';
    const rows = id('m2-progress').children;
    rows[1].firstChild.textContent = draft?.action === 'repair' ? 'Repair ' : 'Install ';
    const problem = session && !latest?.verdict ? connectionProblem(latest?.pause_reason, target(machine)) : undefined;
    const statuses = [
      problem ? [problem.pill, problem.tone]
        : target(machine) ? ['Server saved', 'ok'] : ['Waiting', 'warn'],
      latest?.verdict || latest?.status === 'verifying' ? ['Finished', 'ok']
        : latest?.status === 'paused' ? ['Paused', 'warn'] : latest && session ? ['In progress', 'rec'] : ['To do', ''],
      passed ? ['Passed', 'ok'] : latest?.verdict ? ['Review findings', 'warn']
        : latest?.status === 'verifying' ? ['Checking', 'rec'] : ['To do', ''],
    ];
    statuses.forEach((status, index) => pill(rows[index].lastElementChild, ...status));
    renderConnectionHelp(problem);
    id('ready-title').textContent = draft?.action === 'health' ? `${machine} passed its health check` : `${machine} is ready!`;
    id('m4-verdict').textContent = latest?.verdict ?? '';
    const verified = id('m4-verified-tools');
    if (view === 'ready') {
      verified.replaceChildren();
      for (const tool of provenTools(latest ? [latest] : [], checksPassed)) pill(appendText(verified, 'li', ''), tool.name, 'ok');
    }
    const controls = id('m2-task-controls');
    const parent = view === 'machine-detail' ? id('m4-dashboard-logs') : id('m4-work-slot');
    if (controls.parentElement !== parent) parent.append(controls);
    const targets = tau('poc-targets').parentElement;
    const targetSlot = session || view === 'ready' ? tau('step-task-fold') : id('m4-start-slot');
    if (targets.parentElement !== targetSlot) targetSlot.append(targets);
    for (const node of document.querySelectorAll('[data-work-machine]')) {
      node.hidden = Boolean(machine && node.dataset.workMachine !== machine);
    }
  }

  function installingAction() {
    for (const fallback of document.querySelectorAll('[data-bind]')) {
      fallback.toggleAttribute('data-m4-superseded', Boolean(target(fallback.dataset.bind)));
    }
    const visible = node => !node.closest('[hidden], [data-off-screen], details:not([open])');
    const cardSelector = '[data-requirements-card], [data-ai-key-request]';
    const buttons = '#tau-setup-approve, [data-bind]:not([data-m4-superseded]), [data-withdraw-reinstall], [data-operator-choice]';
    const approval = [...document.querySelectorAll(`${cardSelector}, ${buttons}`)].find(visible);
    const card = approval?.matches(cardSelector) ? approval : approval?.closest('#m4-task-action')?.parentElement ?? approval?.parentElement;
    for (const node of document.querySelectorAll('.focused-approval')) node.classList.toggle('focused-approval', node === card);
    const newApproval = card && !approvalVisible;
    approvalVisible = Boolean(card);
    if (card) {
      card.classList.add('focused-approval');
      const panel = card.closest('#m2-task-controls, #tau-setup');
      if (panel) {
        const focused = document.activeElement;
        // Keep the original decision controls and their container relationships within the flow.
        for (let node = card; node !== panel; node = node.parentElement) {
          const parent = node.parentElement;
          if (parent.firstElementChild !== node) parent.prepend(node);
        }
        if (card.contains(focused) && document.activeElement !== focused) focused.focus({preventScroll: true});
      }
      if (newApproval) window.scrollTo(0, 0);
      return approval.matches(cardSelector)
        ? card.querySelector('[data-requirements-decision="approve"], [data-ai-key-decision="create"]') : approval;
    }
    const available = node => !node.disabled && node.checkVisibility();
    return [...document.querySelectorAll('#m2-work [data-m2-start]')].find(available)
      ?? [...document.querySelectorAll('#m2-work button.main-action:not([data-end-session])')].find(available);
  }

  function renderCreditState(screen) {
    const section = tau('credit');
    const configure = tau('credit-configure');
    const continueButton = id('m4-credit-continue');
    const note = id('m4-credit-note');
    const invoiceBar = id('m4-credit-invoice-bar');
    const invoiceButton = tau('credit-invoice');
    if (screen !== 'ai-credit') {
      section.hidden = false;
      configure.hidden = false;
      continueButton.hidden = true;
      note.hidden = true;
      invoiceBar.classList.add('sticky-cta');
      invoiceButton.classList.add('primary');
      return;
    }
    const invoices = report.credit?.invoices ?? [];
    const latest = invoices.at(-1);
    const unresolved = creditInvoicePending(latest);
    const {session} = work(machine);
    const byoRestore = Boolean(restoringInference && session && !session.credit_backed && !report.poc_configuration?.key_set);
    const paidCount = invoices.filter(item => item.outcome === 'paid').length;
    const topUpDone = topUp && paidCount > topUpBaseline;
    const canContinue = !unresolved && (topUp ? topUpDone : funded());
    const balanceUnread = !unresolved && !byoRestore && Boolean(report.credit?.account)
      && report.credit.balance === null && latest?.outcome === 'paid';
    if (byoRestore) {
      section.hidden = true;
      configure.hidden = true;
      openFold?.('credit', true);
      note.hidden = false;
      note.textContent = 'This session uses your own API key. Re-enter it below, or go back and end the session to use AI credit instead.';
      continueButton.hidden = false;
      continueButton.classList.remove('primary');
      continueButton.textContent = 'Back to setup';
      return;
    }
    section.hidden = false;
    configure.hidden = false;
    if (canContinue) {
      continueButton.hidden = false;
      continueButton.classList.add('primary');
      continueButton.textContent = topUp ? 'Done — back to server' : 'Continue to setup';
      invoiceBar.classList.remove('sticky-cta');
      invoiceButton.classList.remove('primary');
      invoiceButton.textContent = 'Add more credit';
      note.hidden = false;
      note.textContent = topUpDone
        ? 'Credit added. Return to your server or add more below.'
        : 'Your AI credit is ready. Continue to setup or add more below.';
      return;
    }
    continueButton.hidden = true;
    invoiceBar.classList.add('sticky-cta');
    invoiceButton.classList.toggle('primary', !unresolved);
    if (balanceUnread) {
      note.hidden = false;
      note.textContent = 'Previous payment recorded. Tap Check now to refresh your credit balance before creating another invoice.';
    } else if (topUp && !topUpDone && !unresolved) {
      note.hidden = false;
      note.textContent = 'Add more credit below, or tap Back when finished.';
    } else {
      note.hidden = true;
    }
  }

  function renderAction(action) {
    if (stickyAction?.firstElementChild === action) return;
    if (stickyAction?.isConnected) {
      const previous = stickyAction.firstElementChild;
      if (previous) {
        previous.classList.remove('primary');
        stickyAction.replaceWith(previous);
      } else stickyAction.remove();
    }
    stickyAction = undefined;
    if (action) {
      stickyAction = document.createElement('div');
      stickyAction.id = 'm4-task-action';
      stickyAction.className = 'sticky-cta';
      action.before(stickyAction);
      action.classList.add('primary');
      stickyAction.append(action);
    }
  }

  function render() {
    const screen = ceremony ? 'vault-seed' : ready ? view : report.state === 'none' ? 'vault-create' : 'vault-unlock';
    const changed = body.dataset.screen !== screen;
    if (changed || !body.dataset.vaultState) {
      for (const [node, screens] of regions) node.toggleAttribute('data-off-screen', !screens.includes(screen));
    }
    body.dataset.screen = screen;
    body.dataset.vaultState = ready ? 'open' : ceremony ? 'ceremony' : report.state ?? 'starting';
    tau('store-state').textContent = ready ? 'Vault open' : ceremony ? 'Back up vault'
      : report.state === 'locked' ? 'Vault locked' : report.state === 'none' ? 'Set up vault' : 'Opening vault';
    id('vault-title').textContent = ceremony ? 'Save your recovery phrase' : report.state === 'none' ? 'Create your vault'
      : report.state === 'locked' ? 'Unlock your vault' : 'Your vault';
    const back = id('m4-back');
    back.hidden = !ready || !backScreen();
    back.textContent = view === 'machine-detail' ? '← Servers' : '← Back';
    document.querySelector('.brand').hidden = !back.hidden;
    id('m4-header-name').textContent = screen === 'machine-detail' ? machine ?? '' : '';
    const steps = path === 'rent' ? rentSteps : pairSteps;
    const step = steps.indexOf(screen) + 1;
    id('m4-step').textContent = step ? `Step ${step} of ${steps.length}` : '';
    const meter = id('m4-wizard-progress');
    meter.hidden = !step;
    meter.max = steps.length;
    meter.value = step;
    for (const syncAudience of syncAudiences) syncAudience();
    renderServers();
    renderBundle();
    const dashboardAction = screen === 'machine-detail' ? renderDashboard() : undefined;
    renderWork();
    if (screen !== 'installing') {
      approvalVisible = false;
      document.querySelector('.focused-approval')?.classList.remove('focused-approval');
    }
    renderCreditState(screen);
    renderAction(screen === 'installing' ? installingAction() : dashboardAction);
    if (ready) updateOffers();
    id('m2-connection-summary').textContent = ready ? connectionSummary() : '';
    const error = tau('step-machine-error').textContent;
    id('m4-pair-confirm-error').textContent = ready ? error : '';
    id('m4-pair-error').textContent = ready ? error : '';
    if (changed) {
      const title = id(screen === 'home' && id('m4-empty-hero').hidden ? 'servers-title'
        : screen.startsWith('vault-') ? 'vault-title'
          : screen === 'machine-detail' ? 'm2-machine-name' : screen + '-title');
      title?.focus({preventScroll: true});
      window.scrollTo(0, 0);
    }
  }

  return {
    sync, render, workOutcome,
    selectedMachine() { return machine; },
    reviewPurchase() { path = 'rent'; reviewRequested = true; },
    approvePurchase(name) {
      if (purchase().phase === 'terms_changed') return;
      machine = name;
      path = 'rent';
      if (view === 'rent-confirm') setGoal('bundle');
    },
    enroll(name) {
      if (target(name)) {
        pairName.setCustomValidity('Server name already in use. Choose a new name.');
        pairName.reportValidity();
        return false;
      }
      if (view === 'pair-confirm') {
        if (enrollment) return false;
        enrollment = name;
      }
      return true;
    },
    startWork(name) {
      const {session, tasks} = work(name);
      startAttempt = {machine: name, previous: new Set([session?.identity, ...tasks.map(task => task.start_session)])};
      machine = name;
      // The next report updates the screen without rebuilding the start inputs mid-submit.
      view = 'installing';
    },
    goalFor(name) {
      return draft?.machine === name && !work(name).session ? draftGoal() : undefined;
    },
  };
}
