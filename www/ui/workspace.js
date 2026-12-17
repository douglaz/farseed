import {actions, goalText, tools} from './goals.js';
import {parsePairingCode} from './pairing.js';

const id = name => document.getElementById(name);
const tau = name => id('tau-' + name);

function pill(node, text, tone) {
  node.classList.add('pill');
  if (node.textContent !== text) node.textContent = text;
  if (node.dataset.tone !== tone) node.dataset.tone = tone;
}

function appendText(parent, tag, text) {
  const element = document.createElement(tag);
  element.textContent = text;
  parent.append(element);
  return element;
}

function setupTheme() {
  const root = document.documentElement;
  const button = id('m2-theme');
  const system = matchMedia('(prefers-color-scheme: dark)');
  try {
    const saved = localStorage.getItem('farseed-theme');
    if (saved === 'light' || saved === 'dark') root.dataset.theme = saved;
  } catch { /* The toggle also works with storage disabled. */ }
  const current = () => root.dataset.theme ?? (system.matches ? 'dark' : 'light');
  const label = () => button.setAttribute('aria-label', `Switch to ${current() === 'dark' ? 'light' : 'dark'} theme`);
  system.addEventListener('change', label);
  button.addEventListener('click', () => {
    root.dataset.theme = current() === 'dark' ? 'light' : 'dark';
    try { localStorage.setItem('farseed-theme', root.dataset.theme); } catch { /* Keep this tab's choice. */ }
    label();
  });
  label();
}

export function createWorkspace({refresh, newestFirst, checksPassed}) {
  const body = document.body;
  const checkboxes = [...document.querySelectorAll('[name="bundle-tool"]')];
  const custom = id('m2-custom-goal');
  const pairingCode = tau('poc-pairing-code');
  const pairingStatus = id('m2-pair-status');
  const vaultPrompt = id('m2-vault-prompt');
  let report = {};
  let machines = new Map();
  let machine;
  let mode = 'rent';
  let view = 'home';
  let ready = false;
  let ceremonyActive = false;
  let reopening = true;
  let draft;
  let pendingIntent;
  let enrollment;
  let purchaseReview = false;
  let reviewedPurchase;
  let rentalDraft;
  let machineListSignature;
  let bundleSignature;

  const selectTools = () => tools.filter(tool => checkboxes.some(box => box.value === tool.id && box.checked));
  const draftGoal = () => goalText(draft?.action ?? 'bundle', selectTools(), custom.value.trim());
  const confirmed = name => machines.get(name)?.target !== undefined;
  const currentPurchase = () => report.procurement?.phase && report.procurement.phase !== 'handed_off';
  const work = name => {
    const session = report.sessions?.find(item => item.session_state !== 'ended' && item.bound_set?.includes(name));
    const tasks = (report.tasks ?? []).filter(task => task.machine === name && !task.ai_key_renewal).sort(newestFirst);
    const task = session ? tasks.find(task => task.start_session === session.identity) : tasks[0];
    return {session, task, tasks};
  };

  function go(next, focus = true) {
    view = body.dataset.view = next;
    for (const button of document.querySelectorAll('.view-nav [data-go]')) {
      if (button.dataset.go === next) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    }
    if (focus) id(`m2-${next}-title`).focus();
  }

  function setMode(next) {
    mode = body.dataset.destinationMode = next;
    document.querySelector(`[name="m2-destination"][value="${next}"]`).checked = true;
  }

  function setup(next, target, action = 'bundle') {
    setMode(next);
    machine = target;
    draft = {action, machine: target};
    reviewedPurchase = undefined;
    enrollment = undefined;
    go('setup');
    refresh();
  }

  function showMachine(name) {
    machine = name;
    draft = undefined;
    go('machines');
    refresh();
  }

  function focusVaultControl() {
    tau('store')?.scrollIntoView?.({behavior: 'smooth', block: 'start'});
    const control = ['#tau-passphrase', '#tau-unlock', '#tau-create', '#tau-seed-backup-answer', '#tau-seed-backup-input']
      .map(selector => document.querySelector(selector))
      .find(element => element && element.offsetParent !== null && !element.disabled && !element.closest('[inert], [hidden]'));
    control?.focus({preventScroll: true});
  }

  function requireVault(intent) {
    if (ready) return true;
    pendingIntent = intent;
    vaultPrompt.textContent = report.state === 'none'
      ? `Create your vault to continue to ${intent.label}.`
      : ceremonyActive
        ? `Finish the seed backup step to continue to ${intent.label}.`
        : `Unlock your vault to continue to ${intent.label}.`;
    vaultPrompt.hidden = false;
    focusVaultControl();
    return false;
  }

  tau('lock')?.addEventListener('click', () => {
    pendingIntent = undefined;
    vaultPrompt.hidden = true;
    vaultPrompt.textContent = '';
  });

  document.querySelectorAll('[data-go]').forEach(button => button.addEventListener('click', () => {
    const next = button.dataset.go;
    if (next !== 'home' && !requireVault({kind: 'view', view: next, label: button.textContent.trim()})) return;
    if (next === 'setup' && !['bundle', 'manage'].includes(draft?.action)) {
      draft = {action: 'bundle', machine: mode === 'existing' ? machine : undefined};
    }
    go(next);
    refresh();
  }));
  id('m2-new').addEventListener('click', () => {
    if (!requireVault({kind: 'setup', mode: 'rent', label: 'Set up my AI server'})) return;
    setup('rent');
  });
  id('m2-existing').addEventListener('click', () => {
    if (!requireVault({kind: 'setup', mode: 'existing', label: 'Connect an existing machine'})) return;
    setup('existing');
  });
  document.querySelectorAll('[name="m2-destination"]').forEach(radio => radio.addEventListener('change', () => {
    setMode(radio.value);
    machine = undefined;
    draft = {action: 'bundle'};
    refresh();
  }));
  id('m2-continue').addEventListener('click', () => {
    setMode('existing');
    if (draft?.machine !== machine) draft = undefined;
    go('plan');
    refresh();
  });
  id('m2-review-saved').addEventListener('click', () => {
    draft = {action: draft?.action === 'manage' ? 'manage' : 'bundle', machine};
    go('plan');
    refresh();
  });
  document.querySelectorAll('[data-maintenance]').forEach(button => button.addEventListener('click', () => {
    if (!ready || !confirmed(machine)) return;
    const action = button.dataset.maintenance;
    if (action === 'bundle') {
      setup('existing', machine, 'manage');
      id('m2-customize').open = true;
      return;
    }
    setMode('existing');
    draft = {action, machine};
    go('plan');
    refresh();
  }));
  for (const checkbox of checkboxes) checkbox.addEventListener('change', () => {
    const loneTool = selectTools().length === 0;
    if (loneTool) checkbox.checked = true;
    id('m2-bundle-notice').textContent = loneTool ? 'Keep at least one tool selected.' : '';
    refresh();
  });
  custom.addEventListener('input', refresh);

  id('m2-copy-pair-command').addEventListener('click', async () => {
    const command = id('m2-pair-command');
    try {
      await navigator.clipboard.writeText(command.textContent);
      if (ready) id('m2-pair-copy-status').textContent = 'Pairing command copied.';
    } catch {
      const range = document.createRange();
      range.selectNodeContents(command);
      window.getSelection().removeAllRanges();
      window.getSelection().addRange(range);
      if (ready) id('m2-pair-copy-status').textContent = 'Copy the selected command.';
    }
  });
  pairingCode.addEventListener('input', () => {
    pairingCode.setCustomValidity('');
    pairingStatus.textContent = '';
    if (!pairingCode.value.trim()) return;
    try {
      for (const [field, value] of Object.entries(parsePairingCode(pairingCode.value))) {
        tau('poc-' + field).value = value;
      }
      tau('poc-approve-existing').checked = tau('poc-approve-access').checked = false;
    } catch {
      const message = 'Check the pairing code or clear it to enter the details manually.';
      pairingCode.setCustomValidity(message);
      pairingStatus.textContent = message;
    }
  });
  const machineName = tau('poc-machine');
  machineName.addEventListener('input', () => machineName.setCustomValidity(''));

  const connectionSummary = () => [
    ['Machine', tau('poc-machine').value], ['Host', tau('poc-host').value], ['Port', tau('poc-port').value],
    ['Login', tau('poc-user').value], ['Ed25519 fingerprint', tau('poc-pin').value],
  ].map(([key, value]) => `${key}: ${value || '—'}`).join('\n');
  id('m2-copy-connection').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(connectionSummary());
      if (ready) id('m2-copy-status').textContent = 'Connection details copied.';
    } catch {
      if (ready) id('m2-copy-status').textContent = 'Select and copy the connection details above.';
    }
  });
  tau('poc-target-form').addEventListener('input', () => {
    id('m2-connection-summary').textContent = connectionSummary();
    id('m2-copy-status').textContent = '';
  });
  document.addEventListener('invalid', event => {
    for (let fold = event.target.closest('details'); fold; fold = fold.parentElement.closest('details')) fold.open = true;
  }, true);
  setupTheme();

  function sync(store, ceremony) {
    report = store;
    ceremonyActive = Boolean(ceremony);
    ready = store.state === 'unlocked' && !ceremony;
    body.dataset.vaultState = ready ? 'open' : (ceremony ? 'ceremony' : (store.state || 'starting'));
    machines = new Map();
    if (ready) {
      vaultPrompt.hidden = true;
      vaultPrompt.textContent = '';
      for (const item of store.setup ?? []) {
        if (item.entry?.machine) machines.set(item.entry.machine, {bought: item.completed_purchase === true});
      }
      for (const target of store.poc_targets ?? []) machines.set(target.machine, {...machines.get(target.machine), target});
      if (currentPurchase() && store.procurement.machine && !machines.has(store.procurement.machine)) {
        machines.set(store.procurement.machine, {pending: true, bought: true});
      }
      if (reopening && !['suspended', 'reconciling'].includes(store.lifecycle_state)) {
        reopening = false;
        if (!pendingIntent && view === 'home' && currentPurchase()) {
          setMode('rent');
          machine = store.procurement.machine;
          go('plan', false);
        }
      }
      if (pendingIntent) {
        const next = pendingIntent;
        pendingIntent = undefined;
        if (next.kind === 'setup') {
          setMode(next.mode);
          machine = undefined;
          draft = {action: 'bundle'};
          reviewedPurchase = undefined;
          enrollment = undefined;
          go('setup');
        } else {
          if (next.view === 'setup' && !['bundle', 'manage'].includes(draft?.action)) {
            draft = {action: 'bundle', machine: mode === 'existing' ? machine : undefined};
          }
          if (next.view === 'machines' && !machine) machine = machines.keys().next().value;
          go(next.view);
        }
      }
      if (enrollment && confirmed(enrollment)) {
        machine = enrollment;
        draft = {action: 'bundle', machine};
        enrollment = undefined;
        pairingCode.value = '';
        pairingCode.dispatchEvent(new Event('input'));
        for (const field of ['machine', 'host', 'user', 'pin', 'class', 'elevation']) tau('poc-' + field).value = '';
        tau('poc-port').value = tau('poc-port').defaultValue;
        tau('poc-approve-existing').checked = tau('poc-approve-access').checked = false;
        if (view === 'setup') go('plan');
      }
      if (store.page_error_step === 'machine' && store.error) enrollment = undefined;
      if (purchaseReview && store.provider_selection_reviewed) {
        purchaseReview = false;
        reviewedPurchase = true;
        go('plan');
      }
      if (rentalDraft && !rentalDraft.machine && store.procurement?.phase && store.procurement.machine === rentalDraft.name) {
        rentalDraft.machine = rentalDraft.name;
      }
      if (rentalDraft?.machine && confirmed(rentalDraft.machine) && draft === rentalDraft) machine = rentalDraft.machine;
      if (draft?.starting && work(draft.machine).session?.goal?.text === draftGoal()) {
        draft.starting = false;
        draft.started = true;
      }
      if (!machine && view === 'machines') machine = machines.keys().next().value;
      return;
    }
    if (store.state !== 'unlocked') {
      reopening = true;
      machine = undefined;
      enrollment = undefined;
      reviewedPurchase = undefined;
      rentalDraft = undefined;
      purchaseReview = false;
      custom.value = '';
      machineName.setCustomValidity('');
      pairingCode.setCustomValidity('');
      pairingStatus.textContent = '';
      id('m2-pair-copy-status').textContent = '';
      if (!['starting', 'none', 'working'].includes(store.state)) {
        draft = undefined;
        go('home', false);
      }
    }
  }

  function machineBadge(item, {session, task}) {
    if (item.pending) return ['Purchase in progress', 'warn'];
    if (task?.status === 'verifying' && session) return ['Checking health', 'rec'];
    if (task?.status === 'paused' && session) return ['Paused', 'warn'];
    if (task && !task.verdict && task.status !== 'abandoned' && session) return ['Work in progress', 'rec'];
    const verdict = task?.verdict ?? (!session ? item.target?.latest_work?.verdict : undefined);
    if (verdict?.startsWith('Delivered (')) return ['Checks passed', 'ok'];
    if (verdict) return ['Review findings', 'warn'];
    return item.target ? ['Connected profile', 'ok'] : ['Setup pending', 'warn'];
  }

  function machineList() {
    const rows = Array.from(machines, ([name, item]) => [name, machineBadge(item, work(name)), item.pending === true]);
    const signature = JSON.stringify([rows, machine, ready, Boolean(currentPurchase())]);
    if (signature === machineListSignature) return;
    machineListSignature = signature;
    for (const slot of [id('m2-home-machines'), id('m2-machine-picker')]) {
      const focusedName = slot.contains(document.activeElement) ? document.activeElement.dataset.machineName : undefined;
      slot.replaceChildren();
      if (!rows.length) {
        appendText(slot, 'p', ready ? 'No machines yet. Set up a server or connect one you already have.' : 'Open your vault to see your machines.');
        if (ready && slot.id === 'm2-machine-picker') {
          const actions = appendText(slot, 'div', '');
          actions.className = 'quick-actions';
          for (const [label, targetMode, primary] of [['Set up my AI server', 'rent', true], ['Connect an existing machine', 'existing', false]]) {
            const button = appendText(actions, 'button', label);
            button.type = 'button';
            if (primary) button.className = 'primary';
            button.addEventListener('click', () => setup(targetMode));
          }
        }
      }
      else {
        const list = appendText(slot, 'ul', '');
        list.className = 'machine-list';
        for (const [name, [text, tone], pending] of rows) {
          const button = appendText(appendText(list, 'li', ''), 'button', name);
          button.type = 'button';
          button.dataset.machineName = name;
          if (slot.id === 'm2-machine-picker') button.setAttribute('aria-pressed', String(machine === name));
          pill(appendText(button, 'span', ''), text, tone);
          button.addEventListener('click', () => {
            if (pending) {
              setMode('rent');
              machine = name;
              draft = rentalDraft?.name === name ? rentalDraft : {action: 'bundle', machine: name};
              go('plan');
              refresh();
            } else showMachine(name);
          });
          if (focusedName === name && view === 'machines') button.focus({preventScroll: true});
        }
      }
      if (currentPurchase() && !report.procurement.machine) {
        const button = appendText(slot, 'button', 'Continue server purchase');
        button.addEventListener('click', () => { setMode('rent'); go('plan'); refresh(); });
      }
    }
  }

  function renderDashboard() {
    const dashboard = id('m2-dashboard');
    const item = machines.get(machine);
    dashboard.hidden = !item || item.pending;
    const latest = id('m2-machine-latest');
    latest.hidden = true;
    latest.textContent = '';
    if (dashboard.hidden) {
      for (const name of ['name', 'summary', 'live', 'tools']) id(`m2-machine-${name}`).replaceChildren();
      id('m2-active-work').textContent = '';
      return;
    }
    const {session, task, tasks} = work(machine);
    const outcome = item.target?.latest_work ?? task;
    id('m2-continue').hidden = !session && !outcome;
    if (outcome?.verdict) {
      latest.textContent = `Latest check · ${outcome.verdict}`;
      latest.hidden = false;
    } else if (outcome && !session) {
      latest.textContent = outcome.status === 'abandoned' ? 'Latest work stopped.' : 'Latest work ended before checks finished.';
      latest.hidden = false;
    }
    id('m2-machine-name').textContent = machine;
    id('m2-machine-summary').textContent = item.bought ? 'Rented server' : 'Your existing machine';
    const [text, tone] = machineBadge(item, {session, task});
    pill(id('m2-machine-live'), session ? `Work session open · ${text}` : text, tone);
    const services = tasks.find(checksPassed)?.read_plan.filter(read => read.kind === 'running').map(read => read.service.name) ?? [];
    const slot = id('m2-machine-tools');
    slot.replaceChildren();
    for (const tool of tools) {
      const seen = services.some(name => name === tool.id || name === tool.id + '.service');
      const row = appendText(slot, 'li', tool.name);
      pill(appendText(row, 'span', ''), seen ? 'Service verified' : 'Not yet verified', seen ? 'ok' : '');
    }
    for (const button of dashboard.querySelectorAll('[data-maintenance]')) button.disabled = !item.target;
    id('m2-active-work').textContent = session ? 'You can plan maintenance now. End the current work session before starting a different goal.' : '';
  }

  function renderPlan() {
    const purchase = report.procurement ?? {};
    const action = draft?.action ?? 'bundle';
    const target = draft?.machine ?? machine ?? (mode === 'rent' ? purchase.machine : undefined);
    const {session, task} = work(target);
    const actual = session?.goal?.text ?? (typeof task?.goal === 'string' ? task.goal : undefined);
    const pendingDraft = draft && (session ? draftGoal() !== actual : !draft.started);
    const toolPlan = action === 'bundle' || action === 'manage';
    const selected = selectTools();
    if (bundleSignature !== selected.map(tool => tool.id).join(',')) {
      bundleSignature = selected.map(tool => tool.id).join(',');
      id('m2-bundle-tools').replaceChildren();
      for (const tool of selected) pill(appendText(id('m2-bundle-tools'), 'li', ''), tool.name, tool.id === 'hermes' ? 'rec' : 'ok');
    }
    const heading = action === 'bundle' && selected.length === tools.length ? 'Standard AI Bundle' : actions[action];
    id('m2-plan-action').textContent = actual && !pendingDraft ? 'Saved work plan' : heading;
    id('m2-plan-target').textContent = target ? `Machine: ${target}`
      : mode === 'rent' ? `New server${tau('provider-machine').value ? ' · ' + tau('provider-machine').value : ''}`
        : 'Choose or connect a machine to continue.';
    const list = id('m2-plan-tools');
    list.replaceChildren();
    if (toolPlan && (!actual || pendingDraft)) {
      for (const tool of selected) pill(appendText(list, 'li', ''), tool.name, tool.id === 'hermes' ? 'rec' : 'ok');
    }
    const approvals = mode === 'rent' && !confirmed(target)
      ? 'Review the server price and approve the order. You pay its invoice in your wallet. You also review access and what will be installed.'
      : action === 'repair' ? 'Review the diagnosis and proposed fix before approving any change or restart.'
        : action === 'health' ? 'Start with your approval for read-only checks. The goal asks for a report of anything that needs attention.'
          : action === 'manage' ? 'Review the selected tools and any proposed changes before approving them.'
            : 'Approve the connection, then review what will be installed and the checks that confirm it.';
    id('m2-plan-approvals').textContent = pendingDraft && session ? `End the current work session before starting this plan. ${approvals}` : approvals;
    id('m2-open-setup').hidden = Boolean(confirmed(target) || reviewedPurchase || currentPurchase());
    id('m2-plan-goal').hidden = !draft && !actual;
    id('m2-goal-text').textContent = actual && !pendingDraft ? actual : draft ? draftGoal() : '';
    id('m2-plan-goal').firstElementChild.textContent = actual && !pendingDraft ? 'Saved goal' : 'Goal sent when you start';
    const observed = pendingDraft ? undefined : task ?? (!session ? machines.get(target)?.target?.latest_work : undefined);
    const progress = [
      observed?.pause_reason?.includes('host-key') ? ['Check fingerprint', 'err']
        : confirmed(target) ? ['Machine saved', 'ok']
        : currentPurchase() ? ['Waiting for server', 'warn'] : ['To do', ''],
      observed?.verdict || observed?.status === 'verifying' ? ['Finished', 'ok']
        : observed?.status === 'paused' ? ['Paused', 'warn'] : observed?.status === 'abandoned' ? ['Stopped', 'warn']
          : observed && session ? ['In progress', 'rec'] : ['To do', ''],
      observed?.verdict?.startsWith('Delivered (') ? ['Passed', 'ok'] : observed?.verdict ? ['Review findings', 'warn']
        : observed?.status === 'verifying' && session ? ['Checking', 'rec'] : ['To do', ''],
    ];
    const rows = [...id('m2-progress').children];
    rows[1].firstChild.textContent = (action === 'bundle' ? 'Install & Configure' : actions[action]) + ' ';
    rows.forEach((row, index) => pill(row.lastElementChild, ...progress[index]));
  }

  function render() {
    const badge = tau('store-state');
    const vaultText = ready ? 'Vault open' : report.state === 'unlocked' ? 'Back up vault'
      : report.state === 'locked' ? 'Vault locked' : report.state === 'none' ? 'Set up vault'
        : report.state === 'lost' || report.state === 'refused' ? 'Vault unavailable' : 'Opening vault';
    pill(badge, vaultText, ready ? 'ok' : report.state === 'lost' || report.state === 'refused' ? 'err' : 'warn');
    tau('store').hidden = ready && view !== 'home';
    tau('step-task-status').hidden = view === 'machines';
    const savedMachine = confirmed(machine);
    id('m2-review-saved').hidden = !ready || !savedMachine;
    tau('existing-machine').hidden = savedMachine;
    const saved = id('m2-selected-machine');
    saved.hidden = !savedMachine;
    saved.textContent = savedMachine ? `Using ${machine}` : '';
    id('m2-connection-summary').textContent = ready ? connectionSummary() : '';
    if (!ready) id('m2-copy-status').textContent = '';
    id('m2-work').hidden = !ready || (view === 'machines' && !machines.size);
    const controls = id('m2-task-controls');
    const home = view === 'machines' ? id('m2-task-logs') : id('m2-work');
    if (controls.parentElement !== home) home.append(controls);
    for (const node of document.querySelectorAll('[data-work-machine]')) {
      node.hidden = Boolean(machine && node.dataset.workMachine !== machine);
    }
    machineList();
    renderDashboard();
    renderPlan();
  }

  return {
    sync, render,
    selectedMachine() { return machine; },
    hasUnstartedPlan(name) { return draft && draft.machine === name && !draft.started; },
    reviewPurchase() { purchaseReview = true; },
    approvePurchase(name) {
      if (draft?.action === 'bundle' && mode === 'rent' && view === 'plan' && !confirmed(name)) {
        draft.name = name;
        rentalDraft = draft;
      }
    },
    enroll(name) {
      if (machines.has(name)) {
        machineName.setCustomValidity('Machine name already in use. Choose a new name.');
        machineName.reportValidity();
        return false;
      }
      if (view === 'setup' && mode === 'existing') {
        if (enrollment) return false;
        enrollment = name;
      }
      return true;
    },
    startWork(name) {
      if (draft?.machine === name) draft.starting = true;
      machine = name;
      go('plan', view !== 'plan');
    },
    goalFor(name) {
      return draft?.machine === name && !work(name).session ? draftGoal() : undefined;
    },
  };
}
