import {createConnect} from './connect.js';
import {actions, goalAction, goalText, tools} from './goals.js';
import {awaitsDecision, checkedText, defaultGuidedBundleIds, guidedBundleGoal, guidedBundleOptions, guidedBundleSelection, guidedBundleSummary, guidedGoalMode, guidedGoalPoint, guidedGoalTools, guidedStepStates, hermesKeyGoal, hermesKeyOption, isGuidedGoal, journaledRollback, latestBackup, newSnapshot, provenTools, recipes, restoreTools, rollbackAssessment, rollbackScopeText, rollbackState, snapshotConsent, standardOptions, standardSetup, taskVerification, toolStates, unsupportedText, unsupportedTools, validBackupStamp} from './recipes.js';
import {checkCommand, connectionProblem, pairCommand, pairScriptPin, parsePairingCode, readPairingCode, validRelayUrl} from './pairing.js';
import {detailsText, diagnose, diskCheck, parseDiagCode} from './diagnostics.js';

const id = name => document.getElementById(name);
const tau = name => id('tau-' + name);

const GiB = 1024 ** 3;
const cpuRange = offer => [offer.min_cpu, Math.min(offer.max_cpu, 256)];
const memoryRange = offer => [Math.max(offer.min_memory, GiB / 8), Math.min(offer.max_memory, 16 * 1024 * GiB)];
const diskRange = disk => [Math.max(disk.min_disk, GiB), Math.min(disk.max_disk, 1024 ** 5)];
const optionalResources = [
  ['transfer_gb', 'transfer', 'Data transfer in GB'],
  ['network_mbps', 'network', 'Network speed in Mbps'],
];
const inRange = (value, [min, max]) => Number.isSafeInteger(value) && value >= min && value <= max;
const clamp = (value, [min, max]) => Math.min(Math.max(value, min), max);
// A range can end at an odd byte count. Ready sizes use whole GiB where the range allows it.
const clampGiB = (value, range) => Math.max(Math.floor(clamp(value, range) / GiB) * GiB, range[0]);

export function readySizes(offer) {
  // Leave room for the OS and bundle tools on a fresh server.
  const cpu = cpuRange(offer);
  const memory = memoryRange(offer);
  const disk = offer.disks.find(disk => diskRange(disk)[1] >= Math.max(diskRange(disk)[0], 20 * GiB));
  // One CPU is enough for the whole bundle. The smallest size asks for two where the offer has them.
  if (cpu[1] < cpu[0] || memory[1] < Math.max(memory[0], 4 * GiB) || !disk) return [];

  const options = [];
  for (const [name, cores, ram, storage] of [['Small', 2, 4, 20], ['Medium', 4, 8, 40], ['Large', 8, 16, 80]]) {
    const resources = {
      pricing_id: offer.id, cpu: clamp(cores, cpu), memory: clampGiB(ram * GiB, memory),
      disk: clampGiB(storage * GiB, diskRange(disk)), disk_type: disk.disk_type, disk_interface: disk.disk_interface,
      ip4_count: 1, ip6_count: 1,
    };
    for (const [field, range] of optionalResources) {
      if (Object.hasOwn(offer, range)) resources[field] = offer[range].default;
    }
    const previous = options.at(-1)?.resources;
    if (!previous || ['cpu', 'memory', 'disk'].some(field => previous[field] !== resources[field])) {
      if (!customSizeProblem(offer, resources)) options.push({name, resources});
    }
  }
  return options;
}

// Give local guidance for custom sizing. The worker still validates the quote request.
export function customSizeProblem(offer, resources) {
  if (!resources || typeof resources !== 'object' || Array.isArray(resources)) {
    return 'Enter the custom size as a JSON object.';
  }
  const fields = ['pricing_id', 'cpu', 'memory', 'disk', 'disk_type', 'disk_interface', 'ip4_count', 'ip6_count'];
  for (const [field, range, label] of optionalResources) {
    if (Object.hasOwn(offer, range)) {
      fields.push(field);
      const {min, max} = offer[range];
      if (!inRange(resources[field], [min, max])) return `${label} must be a whole number from ${min} to ${max}.`;
    } else if (Object.hasOwn(resources, field)) {
      return `Remove ${field}. This offer does not specify ${label.toLowerCase()}.`;
    }
  }
  if (Object.keys(resources).some(field => !fields.includes(field))) return 'Remove unrecognized custom size fields.';
  if (resources.pricing_id !== offer.id) return `Set pricing_id to ${offer.id} for the selected offer.`;
  const [minCpu, maxCpu] = cpuRange(offer);
  if (!inRange(resources.cpu, [minCpu, maxCpu])) return `Choose a whole number of CPUs from ${minCpu} to ${maxCpu}.`;
  const [minRam, maxRam] = memoryRange(offer);
  if (!inRange(resources.memory, [minRam, maxRam])) return `Choose ${minRam} to ${maxRam} bytes of RAM.`;
  const disks = offer.disks.filter(disk => disk.disk_type === resources.disk_type && disk.disk_interface === resources.disk_interface);
  if (!disks.length) return 'Choose a disk type and interface listed for this offer.';
  if (!disks.some(disk => inRange(resources.disk, diskRange(disk)))) return 'Choose a disk size in bytes within the range for that disk.';
  if (resources.ip4_count !== 1 || ![0, 1].includes(resources.ip6_count)) {
    return 'Choose one IPv4 address and zero or one IPv6 address.';
  }
  return '';
}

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

// Server health from the free, fixed reads: what a reading means and how a card shows it.
// Nothing here asks the AI or spends credit.

const staleAfter = 5 * 60 * 1000;
const refreshEvery = 60 * 1000;

// The bundle's services, by the unit the server runs and the tool that owns it.
const services = [
  {unit: 'hermes', tool: 'hermes', name: 'Hermes'},
  {unit: 'openclaw', tool: 'openclaw', name: 'OpenClaw'},
  {unit: 't3code', tool: 't3code', name: 'T3 Code'},
  {unit: 'demo-harness', name: 'Demo service'},
];

const share = (part, whole) => whole > 0 ? Math.min(100, Math.max(0, Math.round(100 * part / whole))) : 0;

function ageText(age) {
  const seconds = Math.max(0, Math.floor(age / 1000));
  if (seconds < 10) return 'just now';
  if (seconds < 60) return `${Math.floor(seconds / 10) * 10} s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  return `${Math.floor(minutes / 60)} h ago`;
}

const unreachable = {
  host_key: 'This server answered with a different host key than the one you saved, so Farseed did not connect. If you reinstalled it, pair it again.',
  connection: 'This server did not answer. Check that it is switched on and online, then tap Check now.',
  reading: 'This server answered, but its health could not be read. Tap Check now to try again.',
};

// What the latest reading says. `proven` lists the tools this phone has seen running as a
// service: such a service is expected even when its unit is no longer enabled.
function assess(reading, now, proven = []) {
  if (!reading) return {kind: 'none'};
  const age = now - reading.checked_utc * 1000;
  // A reading dated in the future means the clock moved: it is as untrustworthy as an old one.
  const view = {age, stale: age >= staleAfter || age < -60000, checked: `Checked ${ageText(age)}`};
  if (reading.state !== 'read') {
    return {...view, kind: 'unreachable', reason: reading.reason, hint: unreachable[reading.reason] ?? unreachable.connection};
  }
  const rows = services.map(service => {
    const state = reading.units.find(item => item.unit === service.unit) ?? {};
    return {...service, active: Boolean(state.active), expected: Boolean(state.enabled) || proven.includes(service.tool)};
  }).filter(row => row.expected || row.active);
  const disk = share(reading.disk_total - reading.disk_available, reading.disk_total);
  const problems = [
    ...rows.filter(row => !row.active).map(row => `${row.name} is not running`),
    ...(disk >= 90 ? [`The disk is ${disk}% full`] : []),
  ];
  const running = rows.filter(row => row.active).length;
  return {
    ...view,
    kind: problems.length ? 'attention' : 'ok',
    problems,
    rows,
    meters: [
      ['CPU', share(reading.load1, reading.cores * 100), `load ${(reading.load1 / 100).toFixed(2)} on ${reading.cores} core${reading.cores === 1 ? '' : 's'}`],
      ['RAM', share(reading.mem_total - reading.mem_available, reading.mem_total), ''],
      ['Disk', disk, ''],
    ],
    services: rows.length ? `${running} of ${rows.length} service${rows.length === 1 ? '' : 's'} running` : 'No bundle service yet',
    failed: reading.failed_units,
  };
}

// The status pill a reading gives a server whose own state is `[text, tone]`. Open work and
// purchases keep their state; a reading older than five minutes never makes a server Healthy.
function healthStatus(base, view) {
  const [text] = base;
  if (view.kind === 'none' || ['Purchase in progress', 'Needs your decision', 'Paused', 'Working'].includes(text)) return base;
  if (text === 'Setup not finished') return view.kind === 'unreachable' && !view.stale ? ['Unreachable', 'err'] : base;
  if (view.stale) return text === 'Needs attention' ? base : [`Checked ${ageText(view.age)}`, 'stale'];
  if (view.kind === 'unreachable') return ['Unreachable', 'err'];
  if (text === 'Needs attention' || view.kind === 'attention') return ['Needs attention', 'warn'];
  return text === 'Setup pending' ? base : ['Healthy', 'ok'];
}

const order = ['Paid time is over', 'Order failed', 'Needs attention', 'Unreachable', 'Switched off', 'Deletion not confirmed', 'Needs your decision', 'Setup not finished', 'Paused', 'Purchase in progress', 'Working', 'Setup pending', 'Restored · not yet checked'];
// Most urgent first; Healthy last. Equal states keep their saved order.
const severity = text => {
  const rank = order.indexOf(text);
  return rank >= 0 ? rank : text === 'Healthy' ? order.length + 1 : order.length;
};

// Restore points: how a saved point and a finished step read on the server's card.
const pointWhen = text => {
  const at = /^(\d{4}-\d\d-\d\d)T(\d\d:\d\d)/.exec(text ?? '');
  return at ? `${at[1]} ${at[2]} UTC` : 'unknown time';
};
const sizeText = bytes => bytes >= 1048576 ? `${(bytes / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`;
const refusals = {
  no_point: 'That restore point is no longer on the server. Nothing was changed.',
  corrupt: 'That restore point is damaged on the server, so nothing was changed.',
  exists: 'A restore point with that name already exists. Refresh the list.',
  write_failed: 'The server could not write the restore point. Nothing was changed.',
  no_home: 'The login user’s home folder was not found on the server.',
  not_permitted: 'The restore point folder on the server is not a plain folder, so nothing was written.',
  linked_path: 'A symbolic link points to files this restore point cannot safely protect. No settings were changed.',
};
// What a finished step says: [pill, tone, sentence, offer to delete old points].
function stepResult(outcome) {
  if (outcome.kind === 'saved') {
    return outcome.verified
      ? ['Saved · verified', 'ok', `Restore point saved on this server (${sizeText(outcome.bytes)}, ${outcome.files} files) and read back.`]
      : ['Saved · not verified', 'warn', 'The restore point was saved, but reading it back did not match. Save another one.'];
  }
  if (outcome.kind === 'refused') {
    const reason = outcome.reason ?? {};
    return reason.kind === 'low_disk'
      ? ['Not saved', 'warn', `Only ${Math.floor(reason.free_kib / 1024)} MiB is free on this server, and a restore point is saved only while 200 MiB stays free. Delete old restore points to make room.`, true]
      : ['Nothing changed', 'warn', refusals[reason.kind] ?? 'The server refused the step. Nothing was changed.'];
  }
  if (outcome.kind === 'pruned') {
    const count = outcome.removed?.length ?? 0;
    return ['', '', count ? `${count} old restore point${count === 1 ? '' : 's'} deleted.` : 'There was nothing old to delete.'];
  }
  return ['', 'warn', 'The step’s result could not be read. The list is being read again.'];
}

function add(parent, tag, text, name) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (name) node.className = name;
  parent.append(node);
  return node;
}

// Three meters, the service count and the reading's age. `tag` is the wrapper element: a
// server card is a button, so it takes phrasing content only.
function renderMeters(parent, view, tag = 'div') {
  if (view.kind === 'none') return;
  const box = add(parent, tag, undefined, 'health');
  box.dataset.health = view.kind;
  box.toggleAttribute('data-stale', view.stale);
  if (view.kind === 'unreachable') add(box, 'span', view.hint).dataset.healthHint = '';
  else {
    for (const [label, value, detail] of view.meters) {
      const row = add(box, 'span', undefined, 'health-meter');
      row.dataset.meter = label.toLowerCase();
      add(row, 'span', label);
      const meter = add(row, 'meter');
      meter.min = 0;
      meter.max = 100;
      meter.high = 90;
      meter.value = value;
      meter.setAttribute('aria-label', `${label} ${value}%`);
      add(row, 'span', `${value}%`);
      if (detail) row.title = detail;
    }
    add(box, 'span', [view.services, ...view.problems].join(' · ')).dataset.healthServices = '';
  }
  add(box, 'span', view.stale ? `${view.checked} · out of date` : view.checked).dataset.healthAge = '';
}

// One row per bundle service, each with its own log.
function renderServices(list, view, onLog) {
  list.replaceChildren();
  for (const row of view.rows ?? []) {
    const item = add(list, 'li', row.name);
    item.dataset.service = row.unit;
    const side = add(item, 'span', undefined, 'health-service');
    const pill = add(side, 'span', row.active ? 'Running' : 'Stopped', 'pill');
    pill.dataset.tone = row.active ? 'ok' : 'warn';
    const button = add(side, 'button', 'View log');
    button.type = 'button';
    button.dataset.viewLog = row.unit;
    button.setAttribute('aria-label', `View ${row.name} log`);
    button.addEventListener('click', () => onLog(row.unit));
  }
}

const serviceName = unit => services.find(service => service.unit === unit)?.name ?? unit;

function setupTheme() {
  const root = document.documentElement;
  const button = id('m2-theme');
  try {
    if (localStorage.getItem('farseed-theme') === 'light') root.dataset.theme = 'light';
  } catch { /* Theme can still be changed for this page. */ }
  const label = () => {
    const next = root.dataset.theme === 'light' ? 'dark' : 'light';
    button.setAttribute('aria-label', `Switch to ${next} theme`);
    // The phone's status bar follows the theme when the app runs from the home screen.
    document.querySelector('[name="theme-color"]')?.setAttribute('content', next === 'dark' ? '#f4f7f4' : '#0b1310');
    return next;
  };
  button.addEventListener('click', () => {
    root.dataset.theme = label();
    try { localStorage.setItem('farseed-theme', root.dataset.theme); } catch { /* Keep this page's theme. */ }
    label();
  });
  label();
}

// One local vault per origin. Store only display preferences and derived evidence.
const fleetKey = 'farseed-servers';
// `exported` holds the server names in the last server list export, or null before the first.
// `exportedPass` is the relay pass that export carries; undefined for an export saved before it was kept.
const emptyFleet = () => ({removed: new Set(), known: new Map(), exported: null, exportedPass: undefined});
const toolIds = tools.map(tool => tool.id);
const counts = ['load1', 'cores', 'mem_total', 'mem_available', 'disk_total', 'disk_available', 'uptime_secs'];
// The latest health reading of a server, as saved: one per server, never a history.
function savedReading(reading) {
  if (!Number.isSafeInteger(reading?.checked_utc) || reading.checked_utc < 0) return;
  if (reading.state === 'unreachable' && ['host_key', 'connection', 'reading'].includes(reading.reason)) {
    return {checked_utc: reading.checked_utc, state: reading.state, reason: reading.reason};
  }
  if (reading.state !== 'read' || !counts.every(name => Number.isSafeInteger(reading[name]) && reading[name] >= 0) ||
      !Array.isArray(reading.units) || !Array.isArray(reading.failed_units)) return;
  return {checked_utc: reading.checked_utc, state: 'read', ...Object.fromEntries(counts.map(name => [name, reading[name]])),
    units: reading.units.filter(item => typeof item?.unit === 'string').slice(0, 8)
      .map(item => ({unit: item.unit, active: item.active === true, enabled: item.enabled === true})),
    failed_units: reading.failed_units.filter(name => typeof name === 'string').slice(0, 16)};
}
// What the full report of a server's latest run showed, kept for when only its summary, or only its
// status and verdict, is left.
const runKey = task => `${task?.id ?? ''}|${task?.start_session ?? ''}`;
const shortText = text => typeof text === 'string' && text.length <= 300;
const runRecord = record => shortText(record?.key) && typeof record.guided === 'boolean' &&
  ['none', 'passed', 'failed', 'unconfirmed', 'unavailable'].includes(record.kind);
// Older records combined incomplete and unknown results. Neither proves a failed revert.
function savedWarning(entry) {
  const record = entry?.warning ?? entry?.rollback ?? entry?.incomplete;
  if (!shortText(record?.name) || record.answered) return;
  if (record === entry.incomplete) return {name: record.name, verdict: null};
  if (['partial', 'incomplete', undefined].includes(record.verdict?.kind) &&
      [record.checks ?? [], record.npm ?? []].every(Array.isArray)) return record;
}
function readFleet(vault) {
  const fleet = emptyFleet();
  try {
    const saved = JSON.parse(localStorage.getItem(fleetKey));
    if (saved?.vault !== vault) {
      localStorage.removeItem(fleetKey);
      return fleet;
    }
    for (const name of Array.isArray(saved.removed) ? saved.removed : []) if (typeof name === 'string') fleet.removed.add(name);
    if (Array.isArray(saved.exported)) fleet.exported = new Set(saved.exported.filter(name => typeof name === 'string'));
    if (typeof saved.exported_pass === 'string' || saved.exported_pass === null) fleet.exportedPass = saved.exported_pass;
    for (const [name, entry] of Object.entries(saved.known ?? {})) {
      const proven = toolIds.filter(id => ['service', 'cli', 'failed', 'unsupported'].includes(entry?.tools?.[id])).map(id => [id, entry.tools[id]]);
      const warning = savedWarning(entry);
      fleet.known.set(name, {tools: Object.fromEntries(proven),
        ...(validBackupStamp(entry?.backup) && {backup: entry.backup}),
        ...(['direct', 'relay'].includes(entry?.route) && {route: entry.route}),
        ...(savedReading(entry?.health) && {health: savedReading(entry.health)}),
        ...(runRecord(entry?.run) && {run: {key: entry.run.key, guided: entry.run.guided, kind: entry.run.kind}}),
        warning, handled: warning && Number.isSafeInteger(entry.handled) && entry.handled > 0 ? entry.handled : undefined,
        rollback_at: Number.isSafeInteger(entry?.rollback_at) ? entry.rollback_at : undefined,
        interrupted: shortText(entry?.interrupted?.point) ? entry.interrupted : undefined,
        unsettled_rollback: shortText(entry?.unsettled_rollback) ? entry.unsettled_rollback : undefined});
    }
  } catch { /* Unreadable or refused storage starts empty. */ }
  return fleet;
}

const rentSteps = ['rent-server', 'rent-confirm', 'rent-pay', 'ai-credit', 'installing'];
// The first-run path ends on the new server's own page, with its live health card.
const pairSteps = ['pair-connect', 'pair-confirm', 'machine-detail'];
const waitingStates = ['suspended', 'reconciling'];
// The relay pass a server list carries. A cutover to a replacement pass makes the last export stale.
export const passStamp = store => {
  const config = store?.provider_configuration;
  return config?.paid_relay ? `${config.paid_relay_index}@${config.paid_relay}` : null;
};
// The home reminder to export the server list: a server it lacks, or a relay pass it no longer matches.
export function exportReminder({exported, exportedPass, names, pass}) {
  const unlisted = names.filter(name => !exported?.has(name));
  if (!exported) return unlisted.length ? 'Export your server list. With your 12 recovery words, it brings these servers back if this phone is lost.' : '';
  const passChanged = exportedPass !== undefined && exportedPass !== pass;
  if (unlisted.length) {
    return `Your exported server list does not include ${unlisted.join(', ')}. Export it again so a lost phone does not cost you ${unlisted.length === 1 ? 'that server' : 'those servers'}.`
      + (passChanged ? ' It also carries your earlier relay pass.' : '');
  }
  return passChanged ? 'Your relay pass changed after you exported your server list. Export it again so a restore uses the new pass.' : '';
}
export const orderStepText = {'rent-server': 'Choose a system and a size.', 'rent-confirm': 'Check your order. Nothing is ordered yet.',
  'rent-pay': 'After the payment, Farseed goes on by itself.'};
export const creditInvoicePending = invoice => Boolean(invoice && !['paid', 'expired_unpaid', 'abandoned'].includes(invoice.outcome));
// Before the first top-up tells the real rate, every screen estimates with the same one.
export const estimatedUsd = (sats, credit) => (sats * (creditUsdPerSat(credit) ?? 1 / 2000)).toFixed(2);
export const creditUsdPerSat = credit => {
  const rate = credit?.last_topup?.usd / credit?.last_topup?.sat;
  return Number.isFinite(rate) && rate > 0 ? rate : null;
};

export function createWorkspace({refresh, newestFirst, checksPassed, describeWork, openFold, defaultRelay, projectRelay, endSession, goOn, post, aiDefaults, rental}) {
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
  // The same dialog opens for a new setup and for changing the tools of a server; only the first has fixed steps.
  const setupHint = id('m2-custom-hint').textContent;
  const openBundle = manage => {
    id('m2-custom-hint').textContent = manage ? 'An AI makes changes to the tools of a server that is set up. You need prepaid credit or your own AI key.' : setupHint;
    bundleDialog.showModal();
  };
  const serverFolds = ['m8-backups', 'm2-task-logs', 'm12-access'];
  // Each server keeps its own bundle choice, custom text and open folds while the
  // vault is open. '' is a server that has no name yet.
  const choices = new Map();
  let shownFor = '';
  let fleet = emptyFleet();
  let vault;
  let notice = '';
  let reviewingKeys = false;
  let report = {};
  let ready = false;
  let ceremony = false;
  let restoring = false;
  // The welcome is for a browser with no vault. It gives way for good once it is left or a vault is seen.
  let welcomed = false;
  let vaultMissing = false;
  let view = 'home';
  let machine;
  let path;
  let draft;
  // The chat's request for a server it leads to; it becomes that server's suggested goal.
  let chatRequest;
  let startAttempt;
  let enrollment;
  let pendingRoute;
  let relayEdited = false;
  let reviewRequested = false;
  let reopening = true;
  let topUp = false;
  let topUpBaseline = 0;
  // How a stopped task goes on once the credit it waits for is there.
  let creditWait;
  // 'credit' or 'own' while an AI is being turned on from the gate or the conversation.
  let gateFlow = null;
  let restoringInference = false;
  let catalogueRequested = false;
  let startFrom = 'home';
  let activeSessionIdentity;
  let stickyAction;
  let approvalVisible = false;
  let listSignature;
  let offersSignature;
  let relayBeforeCode;
  // Health reads in flight, by request; the servers still to read, one at a time; the open log.
  const healthRequests = new Map();
  let healthQueue = [];
  let homeChecked = false;
  let log;
  // Restore points: the vault's view of each server, requests in flight, each server's last
  // step result, and the approval card that is open.
  const points = new Map();
  const pointRequests = new Map();
  const pointResults = new Map();
  const guidedSelections = new Map();
  // Servers whose last restore point reply came without a view of what the vault knows.
  const viewMissing = new Set();
  // Rollbacks that ended refused after their window closed, until a window can say so.
  const untold = new Map();
  const approveDialog = id('m11-approve');
  let approval;

  // The guided bundle card and the one-tap rollback cards.
  const rollbackCard = document.createElement('section');
  rollbackCard.id = 'rollback-card';
  rollbackCard.className = 'step rollback-card';
  rollbackCard.setAttribute('aria-label', 'One-tap rollback');
  rollbackCard.hidden = true;

  const guidedCard = document.createElement('section');
  guidedCard.id = 'guided-bundle';
  guidedCard.className = 'step guided-bundle';
  guidedCard.setAttribute('aria-label', 'Guided Standard AI Bundle');
  guidedCard.hidden = true;
  // Puts nodes beside a part of the page, also in a document without these DOM methods.
  const place = (target, side, ...nodes) => {
    if (typeof target?.[side] === 'function') return target[side](...nodes);
    const next = side === 'before' ? target : target?.nextSibling ?? null;
    for (const node of nodes) target?.parentNode?.insertBefore?.(node, next);
  };
  place(id('m11-health'), 'before', rollbackCard, guidedCard);

  const workRollbackCard = document.createElement('section');
  workRollbackCard.id = 'work-rollback-card';
  workRollbackCard.className = 'step rollback-card';
  workRollbackCard.setAttribute('aria-label', 'One-tap rollback');
  workRollbackCard.hidden = true;
  place(id('m7-connection-help'), 'after', workRollbackCard);

  const guidedGate = document.createElement('section');
  guidedGate.id = 'guided-gate';
  guidedGate.className = 'step guided-bundle';
  guidedGate.setAttribute('aria-label', 'Pre-change restore point');
  guidedGate.hidden = true;
  place(id('m7-connection-help'), 'after', guidedGate);

  // The offer to finish a stopped setup with the fixed steps, and the setup being finished by one press.
  const finishCard = document.createElement('section');
  finishCard.className = 'step';
  finishCard.setAttribute('aria-label', 'Finish the setup');
  finishCard.hidden = true;
  place(guidedGate, 'after', finishCard);
  let finishing;

  const readyRollbackCard = document.createElement('section');
  readyRollbackCard.id = 'ready-rollback-card';
  readyRollbackCard.className = 'step rollback-card';
  readyRollbackCard.setAttribute('aria-label', 'One-tap rollback');
  readyRollbackCard.hidden = true;
  place(id('m4-tool-notes'), 'after', readyRollbackCard);

  const restoreProgressRow = document.createElement('li');
  restoreProgressRow.dataset.guidedStep = 'restore-point';
  restoreProgressRow.textContent = 'Pre-change restore point ';
  restoreProgressRow.append(Object.assign(document.createElement('span'), {className: 'pill'}));
  restoreProgressRow.hidden = true;
  place(id('m2-progress').children[0], 'after', restoreProgressRow);
  // Device keys: requests in flight, each server's last key listing or message, the re-pair
  // being compared, an access request under review and this device's own access request.
  const deviceRequests = new Map();
  const deviceViews = new Map();
  const accessNotes = new Map();
  // The restored rental whose host keys the provider is being asked about.
  let keyCheck;
  let repairing;
  let addReview;
  let requestList;
  let lastSettle = 0;
  let lastReread = 0;
  let settleEvery = 15000;
  // Pairing: the keys the pairing command authorizes (asked for when the connect screen opens),
  // the connection test of the server before it is saved, and the server whose install waits for
  // an AI to be turned on.
  let pairKeys;
  let keysRequest;
  let trial;
  let installAfterAi;

  const selectTools = () => tools.filter(tool => checkboxes.some(box => box.value === tool.id && box.checked));
  const getGuided = name => {
    const key = name ?? '';
    if (!guidedSelections.has(key)) guidedSelections.set(key, {ids: [...defaultGuidedBundleIds], notice: ''});
    return guidedSelections.get(key);
  };
  const draftGoal = () => {
    if (!draft || draft.machine !== machine) return undefined;
    if (draft.guided) {
      return guidedBundleGoal(draft.action, draft.tools.map(tool => tool.id), draft.extra, {restorePoint: draft.restorePoint, standard: standardDraft()});
    }
    return goalText(draft.action, draft.tools, draft.extra);
  };
  // A guided setup without written instructions is the standard setup: fixed steps, no AI.
  const standardDraft = () => Boolean(draft?.guided && draft.action === 'bundle' && !draft.extra);
  const requestFor = name => draft?.machine === name && draft.action === 'request' && !work(name).session ? draft.extra : undefined;
  const funded = () => report.credit?.can_start || report.poc_configuration?.key_set;
  const waiting = () => waitingStates.includes(report.lifecycle_state);
  const purchase = () => report.procurement ?? {};
  const purchaseOpen = () => Boolean(purchase().phase && purchase().phase !== 'handed_off');
  const targets = () => report.poc_targets ?? [];
  const target = name => targets().find(item => item.machine === name);
  const rented = name => (purchase().phase === 'handed_off' && purchase().machine === name)
    || report.setup?.some(item => (item.completed_purchase || item.entry?.vendor === 'provisiond') && item.entry?.machine === name);
  const work = name => {
    const session = report.sessions?.find(item => item.session_state !== 'ended' && item.bound_set?.includes(name));
    const tasks = (report.tasks ?? []).filter(task => task.machine === name && !task.ai_key_renewal).sort(newestFirst);
    const task = session ? tasks.find(task => task.start_session === session.identity) : tasks[0];
    return {session, task, tasks};
  };

  function workOutcome(name) {
    if (name === undefined) return {};
    const {session, task, tasks} = work(name);
    // A setup being finished has left its earlier work behind.
    if (finishing?.machine === name) return {session};
    if (startAttempt?.machine === name) {
      return {session, task: tasks.find(task => task.start_session && task.start_session === startAttempt.session)};
    }
    if (session) {
      return {session, task: tasks.find(task => !task.summary && task.start_session === session.identity) ?? task};
    }
    return {task: draft?.machine === name ? undefined : task ?? target(name)?.latest_work};
  }

  // Whether a session is over and other work has taken its place on that server.
  function superseded(name, identity) {
    const {session, task} = work(name);
    if (finishing?.machine === name) return true;
    if (session) return session.identity !== identity;
    return draft?.machine === name || (task?.start_session !== undefined && task.start_session !== identity);
  }

  // A server's bundle setup that stopped or ended without a delivery, for whatever reason: the
  // standard setup can finish it, with no AI. Undefined while it goes on or waits for the person's
  // own decision, and once later work set up all its tools.
  function unfinishedSetup(name = machine) {
    const {session, task: latest, tasks} = work(name);
    const isBundle = task => guidedGoalMode(task?.goal) === 'bundle' && guidedGoalTools(task?.goal).length > 0;
    const task = session ? latest : tasks.find(isBundle);
    // A server that its provider deleted or switched off has nothing to finish.
    if (!target(name) || rental?.label(name) || !isBundle(task) || task.verdict?.startsWith('Delivered (')) return;
    if (rollbackBars(name) || task.creation_rank < points.get(name)?.reverted_before) return;
    if (session && !task.verdict && task.status !== 'abandoned') {
      if (awaitsDecision(task, session) || !describeWork({session, task}, report)?.needs) return;
      // Credit whose balance is still being read may carry the work on by itself.
      if (task.status !== 'paused' && session.credit_backed && report.credit?.balance === null) return;
    }
    const ids = guidedGoalTools(task.goal);
    if (!session && task !== tasks[0] && ids.every(id => Object.hasOwn(known(name).tools, id))) return;
    const able = ids.filter(id => !cannotRun(name, id));
    return {task, session, ids: able.length ? able : ids, point: guidedGoalPoint(task.goal), fixed: session?.goal?.template === standardSetup};
  }

  // While a rollback is open or was cut short, the server takes no setup. One that worked took the setup back.
  const rollbackBars = name => ['pending', 'interrupted', 'verified'].includes(rollbackNow(name)?.state);

  // What the full tasks in this report, and the ones this phone saw before them, prove.
  const known = name => fleet.known.get(name) ?? {tools: {}};
  const fullTasks = name => work(name).tasks.filter(task => !task.summary);
  const states = name => toolStates(fullTasks(name), checksPassed, known(name).tools);
  // A server with open work is never hidden: its session would run unseen.
  const removed = name => fleet.removed.has(name) && !work(name).session;
  const removalBlock = () => work(machine).session ? 'End the open work session first. Its work would continue unseen.'
    : waiting() ? 'Wait for the vault to finish checking saved work.' : '';

  function writeFleet() {
    if (!vault) return false;
    try {
      localStorage.setItem(fleetKey, JSON.stringify({vault, removed: [...fleet.removed], known: Object.fromEntries(fleet.known),
        ...(fleet.exported && {exported: [...fleet.exported]}),
        ...(fleet.exported && fleet.exportedPass !== undefined && {exported_pass: fleet.exportedPass})}));
      return true;
    } catch { return false; }
  }

  // The record of the newest run in the report. A summary never replaces what its full report showed.
  function latestRun(name) {
    const saved = known(name).run;
    const task = work(name).tasks[0];
    if (!task || (task.summary && saved?.key === runKey(task))) return saved;
    return {key: runKey(task), guided: isGuidedGoal(task.goal), kind: taskVerification(task, checksPassed).kind};
  }
  // Whether the saved record lets a delivered run without check results read as healthy. A guided run
  // needs its own full report to have passed every decisive check. `task` is absent once the report
  // holds only the run's status and verdict: the record is then of the newest run this phone saw, and
  // without one only the tools verified here vouch for the server.
  function evidenceHolds(name, task) {
    const run = known(name).run;
    if (task && run?.key !== runKey(task)) return !isGuidedGoal(task.goal);
    if (!run) return provenIds(name).length > 0;
    return run.kind === 'passed' || (!run.guided && run.kind === 'unavailable');
  }
  const stale = name => (points.get(name)?.position ?? -1) < report.journal_position;
  const freshPoints = name => points.has(name) && !stale(name) && !viewMissing.has(name);
  function rollbackNow(name) {
    const view = points.get(name);
    const saved = known(name);
    const state = rollbackState(view ?? {rollback: saved.warning, rollback_at: saved.handled,
      interrupted: saved.interrupted, unsettled_rollback: saved.unsettled_rollback},
      Number.isSafeInteger(view?.rollback_at) && view.rollback_at > 0 && freshPoints(name) && !waiting(), saved.handled);
    // A listing on its way can still reveal an interruption.
    if (state && pointsBusy(name)) state.mark = undefined;
    const note = pointResults.get(name);
    if (state?.state === 'pending' && note?.[0] === '') state.text += ` ${note[2]}`;
    return state;
  }

  function markButton(parent, name, at) {
    if (!at) return;
    const owner = vault;
    const button = appendText(parent, 'button', 'Mark as handled');
    button.type = 'button';
    button.className = 'secondary';
    button.dataset.markHandled = '';
    button.addEventListener('click', () => {
      if (!ready || vault !== owner || name !== machine || rollbackNow(name)?.mark !== at) return;
      known(name).handled = at;
      resetHealth(name);
      render();
    });
  }

  function remember() {
    let changed = false;
    const saved = new Set(targets().map(server => server.machine));
    for (const name of saved) {
      const full = fullTasks(name);
      const backup = [latestBackup(full), known(name).backup].filter(Boolean).sort().at(-1);
      const route = pendingRoute?.name === name ? pendingRoute.route : known(name).route;
      const tools = Object.fromEntries(states(name).filter(tool => tool.how).map(tool => [tool.id, tool.how]));
      // A reading from before a service was proven cannot say whether it runs: it is read again.
      const health = Object.entries(tools).some(([id, how]) => how === 'service' && known(name).tools[id] !== 'service') ? undefined : known(name).health;
      const run = latestRun(name);
      const view = points.get(name);
      const savedResult = known(name);
      const warning = !view ? savedResult.warning : view.rollback?.verdict?.kind !== 'verified' ? view.rollback : undefined;
      const handled = !view || (warning && view.rollback_at === savedResult.handled &&
        warning.safety === savedResult.warning?.safety) ? savedResult.handled : undefined;
      const {interrupted, unsettled_rollback} = view ?? savedResult;
      const entry = {tools, ...(backup && {backup}), ...(route && {route}), ...(health && {health}), ...(run && {run}),
        warning, handled, rollback_at: (view ?? savedResult).rollback_at, interrupted: interrupted || undefined,
        unsettled_rollback: unsettled_rollback || undefined};
      if (JSON.stringify(entry) === JSON.stringify(known(name))) continue;
      changed = true;
      const lost = Object.keys(tools).filter(id => tools[id] === 'unsupported' && !cannotRun(name, id));
      fleet.known.set(name, entry);
      if (lost.length) unpick(name, lost);
    }
    // Reconciling can withhold the list for a moment; only a list that is there retires a name.
    for (const names of saved.size && !waiting() ? [fleet.removed, fleet.known] : []) {
      // A server that was ordered and never saved can be off the list too.
      for (const name of [...names.keys()]) if (!saved.has(name) && !(names === fleet.removed && report.setup?.some(row => row.entry?.machine === name))) { names.delete(name); changed = true; }
    }
    if (changed) writeFleet();
  }

  // Tools just found unsupported leave every selection for that server; a person can pick them again.
  function unpick(name, lost) {
    const chosen = getGuided(name);
    chosen.ids = guidedBundleSelection(chosen.ids.filter(id => !lost.includes(id))).map(item => item.id);
    const saved = choices.get(name);
    if (saved) saved.tools = saved.tools.filter(id => !lost.includes(id));
    if (shownFor === name) for (const box of checkboxes) if (lost.includes(box.value)) box.checked = false;
  }

  function showChoices(saved, name) {
    for (const box of checkboxes) box.checked = saved ? saved.tools.includes(box.value) : !cannotRun(name, box.value);
    custom.value = saved?.extra ?? '';
    for (const name of serverFolds) id(name).open = Boolean(saved?.folds.includes(name));
    id('m2-bundle-notice').textContent = '';
  }
  // Puts the selected server's own choices in the shared controls. A server named in the middle
  // of its setup (`adopt`) keeps what was chosen for it so far.
  function followServer(adopt) {
    const next = machine ?? '';
    if (next === shownFor) return;
    choices.set(shownFor, {tools: selectTools().map(tool => tool.id), extra: custom.value,
      folds: serverFolds.filter(name => id(name).open)});
    if (adopt && shownFor === '' && !choices.has(next)) choices.delete('');
    else showChoices(choices.get(next), next);
    shownFor = next;
  }

  function go(next) {
    if (next !== 'home') notice = '';
    if (next !== 'installing' || machine !== finishing?.machine) finishing = undefined;
    if (view === 'pair-confirm' && next !== view && trial?.status === 'testing') trial = undefined;
    view = next;
    refresh();
  }

  // A stopped setup's way back, on the rollback card of the same screen: its own restore point, while
  // the server still lists it as verified and the card can start it: not from an old list, nor while a step is open.
  function canRollBack(task, session) {
    const name = guidedGoalPoint(session?.goal?.text ?? task?.goal), saved = points.get(task.machine);
    return Boolean(name) && !rollbackBars(task.machine) && freshPoints(task.machine) && !pointsBusy(task.machine) && !saved?.unsettled && !saved?.relist && Boolean(saved?.points?.some(point => point?.name === name && point.verified));
  }

  // A rental's Standard AI Bundle is the guided setup: the order's picks and instructions,
  // then a restore point before Start. A request from the chat stays that request.
  function setUpRented(name) {
    machine = name;
    if (!draft) {
      draft = chatRequest ? {action: 'request', machine, tools: [], extra: chatRequest}
        : guidedDraft(machine, 'bundle', selectTools(), custom.value.trim());
    } else if (draft.action === 'bundle' && !draft.guided) draft = guidedDraft(machine, 'bundle', draft.tools, draft.extra);
    chatRequest = undefined;
    view = standardDraft() || funded() ? 'installing' : 'ai-credit';
  }

  function startWork(name) {
    const {session, tasks} = work(name);
    startAttempt = {machine: name, previous: new Set([session?.identity, ...tasks.map(task => task.start_session)])};
    machine = name;
    // The next report updates the screen without rebuilding the start inputs mid-submit.
    view = 'installing';
  }
  // `key_set` also counts the key a session made from its credit; that one is not the person's own.
  const ownKeySet = () => Boolean(report.poc_configuration?.key_set && !report.credit?.selected);
  // `ownKey`: the waiting work goes on just as well with the person's own AI key.
  function addCredit(name, goOn, ownKey = false) {
    if (!ready || name !== machine) return;
    creditWait = {goOn, ownKey};
    topUp = true;
    topUpBaseline = (report.credit?.invoices ?? []).filter(item => item.outcome === 'paid').length;
    go('ai-credit');
  }

  function setGoal(action) {
    startAttempt = undefined;
    // A repair compares only the tools verified on this server, never the bundle picker's choice.
    const chosen = action === 'repair' ? tools.filter(tool => provenIds(machine).includes(tool.id)) : selectTools();
    draft = {action, machine, tools: chosen, extra: custom.value.trim()};
  }

  // What a rented server is for: the request from the chat, or the picked tools.
  function setRentalGoal() {
    setGoal('bundle');
    if (chatRequest) draft = {action: 'request', machine, tools: [], extra: chatRequest};
  }

  // Work that needs an AI: straight on when one is on; a rented server's path has its own credit
  // step; otherwise the AI gate asks for credit or an own endpoint, then the work goes on.
  function prepareWork() {
    if (standardDraft() || funded() || work(machine).session) go('installing');
    else if (path === 'rent') go('ai-credit');
    else {
      installAfterAi = machine;
      gateFlow = null;
      go('ai-gate');
    }
  }

  // `setup` opens the setup screen also when the server's session has ended.
  function showServer(name, setup = false) {
    installAfterAi = undefined;
    machine = name;
    followServer();
    draft = undefined;
    startAttempt = undefined;
    topUp = false;
    restoringInference = false;
    creditWait = undefined;
    if (rental?.open() === name && !(purchaseOpen() && purchase().machine === name)) {
      path = 'rent';
      rental.use(true);
      go('rent-pay');
      return;
    }
    if (purchaseOpen() && purchase().machine === name) {
      rental?.use(false);
      path = 'rent';
      go(purchase().phase === 'terms_changed' ? 'rent-confirm' : 'rent-pay');
      return;
    }
    const {session, task} = work(name);
    path = undefined;
    if (setup || (session && !task?.verdict)) {
      go('installing');
    } else go('machine-detail');
  }

  function needsInitialGoal() {
    const server = target(machine);
    const {session, task} = work(machine);
    // A restored server was set up from another phone: it starts with a check, not a setup.
    return Boolean(server && !server.restored && !session && !task && !server.latest_work);
  }

  const backTo = {
    'add-server': 'home', 'rent-confirm': 'rent-server', 'rent-pay': 'home',
    'pair-confirm': 'pair-connect', 'machine-detail': 'home', 'remove-server': 'machine-detail', 'rented-server': 'machine-detail',
  };
  function backScreen() {
    if (view === 'rent-server' || view === 'pair-connect') return startFrom;
    if (view === 'rent-confirm' && purchaseOpen() && !rental?.active()) return 'home';
    if (view === 'ai-own' || (view === 'ai-credit' && gateFlow)) return 'ai-gate';
    if (view === 'ai-credit' && reviewingKeys) return 'remove-server';
    if (view === 'ai-credit' && (restoringInference || creditWait)) return 'installing';
    if (view === 'ai-credit' && path === 'pair') return 'machine-detail';
    if (view === 'ai-gate' && installAfterAi && target(installAfterAi)) return 'machine-detail';
    if (['ai-credit', 'installing', 'ready'].includes(view)) return path || !target(machine) ? 'home' : 'machine-detail';
    return backTo[view];
  }

  function start(next) {
    if (!ready) return;
    startFrom = view;
    gateFlow = null;
    machine = undefined;
    draft = undefined;
    chatRequest = undefined;
    startAttempt = undefined;
    topUp = false;
    restoringInference = false;
    path = next;
    installAfterAi = undefined;
    trial = undefined;
    followServer();
    if (next === 'pair') {
      askPairingKeys();
      const shown = relayBeforeCode ?? tau('poc-relay').value;
      const relay = shown === projectRelay?.() ? '' : shown;
      relayBeforeCode = undefined;
      pairingForm.reset();
      relayEdited = false;
      tau('poc-relay').value = pairRelay.value = relay;
      clearPairing();
      showPairCommand();
      updatePairAccess();
      go('pair-connect');
    } else if (purchaseOpen()) showServer(purchase().machine);
    else if (rental?.waits()) showServer(rental.open());
    else {
      rental?.use(false);
      catalogueRequested = false;
      go('rent-server');
    }
  }

  id('m4-back').addEventListener('click', () => {
    const next = backScreen();
    if (view === 'ai-gate' && next === 'machine-detail') {
      machine = installAfterAi;
      installAfterAi = undefined;
    }
    if (view === 'rent-confirm' && !purchaseOpen()) catalogueRequested = true;
    if (view === 'ai-credit') { creditWait = undefined; topUp = false; topUpBaseline = 0; restoringInference = false; reviewingKeys = false; }
    if (next === 'ai-gate') gateFlow = null;
    go(next);
  });
  id('m4-add').addEventListener('click', () => go('add-server'));
  id('m2-new').addEventListener('click', () => start('rent'));
  id('m2-existing').addEventListener('click', () => start('pair'));
  id('m4-edit-bundle').addEventListener('click', () => openBundle(false));
  id('m4-open-server').addEventListener('click', () => showServer(machine));
  id('m15-work-open').addEventListener('click', event => {
    gateFlow = null;
    reviewingKeys = false;
    const name = event.currentTarget.dataset.workServer;
    showServer(name, true);
    // Other work is only opened: its session may wait for an approval.
    if (unfinishedSetup(name)) finishSetup(name);
  });
  id('m2-continue').addEventListener('click', () => {
    draft = undefined;
    startAttempt = undefined;
    if (needsInitialGoal()) {
      path = rented(machine) ? 'rent' : 'pair';
      // A new server's first goal is the guided Standard AI Bundle: the picked tools, and a
      // restore point saved before Start appears.
      beginGuidedBundle('bundle');
      return;
    }
    if (unfinishedSetup()) {
      showServer(machine, true);
      finishSetup(machine);
    } else prepareWork();
  });
  id('m2-open-work').addEventListener('click', () => showServer(machine, true));
  id('m4-top-up').addEventListener('click', () => {
    topUp = true;
    topUpBaseline = (report.credit?.invoices ?? []).filter(item => item.outcome === 'paid').length;
    go('ai-credit');
  });
  function restoreInference() {
    restoringInference = true;
    go('ai-credit');
    openFold?.('credit', true);
  }
  id('m4-restore-inference').addEventListener('click', restoreInference);
  id('m4-credit-continue').addEventListener('click', () => {
    const next = gateFlow ? 'ai-chat' : reviewingKeys ? 'remove-server' : creditWait ? 'installing' : topUp ? (target(machine) ? 'machine-detail' : 'home') : 'installing';
    topUp = false;
    topUpBaseline = 0;
    restoringInference = false;
    reviewingKeys = false;
    gateFlow = null;
    go(next);
  });
  id('m8-remove').addEventListener('click', () => {
    if (ready && target(machine)) go('remove-server');
  });
  // The leftover-key line and its Revoke button live on the AI credit screen.
  id('m8-review-keys').addEventListener('click', () => {
    topUp = reviewingKeys = true;
    topUpBaseline = (report.credit?.invoices ?? []).filter(item => item.outcome === 'paid').length;
    go('ai-credit');
  });
  function removeFromList(name) {
    fleet.removed.add(name);
    const saved = writeFleet();
    view = 'home';
    notice = `${name} was removed from this list. To bring it back, open Vault settings below.` +
      (saved ? '' : ' This change lasts until you lock or reload.');
    refresh();
  }
  id('m8-remove-confirm').addEventListener('click', () => {
    if (ready && target(machine) && !removalBlock()) removeFromList(machine);
  });
  document.querySelectorAll('[data-maintenance]').forEach(button => button.addEventListener('click', () => {
    if (!ready || !target(machine) || work(machine).session) return;
    const action = button.dataset.maintenance;
    // Work that can change verified tools starts from a restore point, unless it is declined.
    if (action === 'bundle') {
      openBundle(true);
      bundleDialog.addEventListener('close', () => {
        if (bundleDialog.returnValue !== 'apply' || !ready) return;
        beginProtectedWork('manage');
      }, {once: true});
    } else if (action === 'repair') beginProtectedWork(action);
    else beginWork(action);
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
    {relay: pairRelay.value, target: pairTarget.value}, pairKeys?.tagged);
  // The [[client]] entry a self-hosted relay needs for this phone and this server.
  let relayWaits, relayHome;
  const relayEntry = () => diagnose({trial: {cause: 'relay', reason: 'pass'}}, {relayKey: pairKeys?.relay_pubkey,
    server: relayWaits ?? (pairValue('host') ? `${pairValue('host')}:${pairValue('port')}` : undefined)}).next.command;
  // A server that was just rented waits for a relay of one's own: the same entry, with its real address.
  function relayAccess(server, place) {
    if (server === relayWaits) return;
    const block = id('m13-relay-access');
    relayHome ??= block.parentElement;
    relayWaits = server;
    (server ? place : relayHome).append(block);
    block.open = Boolean(server);
    if (server) askPairingKeys();
    showPairCommand();
  }
  function showPairCommand() {
    const nat = document.querySelector('[name="pair-reach"]:checked').value === 'nat';
    for (const node of document.querySelectorAll('[data-behind-nat]')) node.hidden = !nat;
    id('m13-relay-field').hidden = nat;
    const {text, missing} = chosenCommand();
    id('m2-pair-command').textContent = missing === 'Preparing this phone’s key…' ? missing : text;
    id('m2-copy-pair-command').disabled = !pairKeys;
    id('m2-pair-copy-status').textContent = pairKeys?.error ?? '';
    id('m13-script-sum').textContent = pairScriptPin.sha256;
    id('m13-relay-entry').textContent = pairKeys ? relayEntry() : '';
    id('m13-check-command').textContent = checkCommand(tau('poc-relay').value);
    // A pass of the project relay covers only the servers a rental hands over.
    const project = Boolean(projectRelay?.()) && tau('poc-relay').value === projectRelay();
    id('m13-relay-hint').hidden = project;
    id('m13-relay-project').hidden = !project;
  }
  function askPairingKeys() {
    pairKeys = undefined;
    keysRequest = crypto.randomUUID();
    post?.({pairing_keys: {request: keysRequest}});
  }
  function nameFree(name) {
    if (!target(name)) return true;
    pairName.setCustomValidity(fleet.removed.has(name) ? 'A removed server has this name. Restore it from Vault settings, or choose a new name.'
      : 'Server name already in use. Choose a new name.');
    pairName.reportValidity();
    return false;
  }
  function enrollGuard(name, relay) {
    if (!nameFree(name) || enrollment) return false;
    enrollment = name;
    const customRelay = relayBeforeCode !== undefined || relayEdited || relay !== defaultRelay?.();
    pendingRoute = {name, route: customRelay ? 'relay' : 'direct'};
    return true;
  }
  function receivePairingKeys(data) {
    if (!ready || data.request !== keysRequest) return;
    keysRequest = undefined;
    pairKeys = data.keys ?? {error: 'This phone’s key could not be prepared. Go back and open Connect your server again.'};
    if (pairKeys.error) pairKeys = undefined;
    showPairCommand();
    if (data.error) id('m2-pair-copy-status').textContent = 'This phone’s key could not be prepared. Go back and open Connect your server again.';
  }
  for (const field of [...document.querySelectorAll('[name="pair-reach"]'), pairRelay, pairTarget]) field.addEventListener('input', showPairCommand);
  id('m2-copy-pair-command').addEventListener('click', () => {
    const {text, missing} = chosenCommand();
    if (missing) id('m2-pair-copy-status').textContent = missing;
    else copy(text, id('m2-pair-copy-status'), 'Select and copy the command above.');
  });
  const pairValue = field => tau('poc-' + field).value;
  const connectionSummary = () => `${pairValue('user')}@${pairValue('host')}:${pairValue('port')}\n${pairValue('pin')}`;
  id('m13-copy-relay-entry').addEventListener('click', () => copy(relayEntry(), id('m13-relay-copy-status'), 'Select and copy the entry above.'));
  id('m13-copy-check').addEventListener('click', () => copy(checkCommand(tau('poc-relay').value), id('m13-check-copy-status'), 'Select and copy the command above.'));
  tau('poc-relay').addEventListener('input', showPairCommand);
  // A pasted check result is explained by the same table as a failed connection.
  id('m13-diag-code').addEventListener('input', () => {
    const value = id('m13-diag-code').value.trim();
    const diag = value ? parseDiagCode(value) : undefined;
    const found = diag && diagnose({diag}, diagnosisContext());
    const box = id('m13-diag-result');
    box.hidden = !value;
    box.dataset.cause = found?.id ?? (diag ? 'none' : 'invalid');
    id('m13-diag-title').textContent = !diag ? 'That is not a check result. Copy the whole line that starts with farseed-diag-v1:.'
      : found ? found.title : 'The check found nothing wrong on the server.';
    id('m13-diag-cause').textContent = found?.cause ?? (diag ? 'If the connection still fails, the cause is between the relay and this phone: Connect server names it.' : '');
    renderNext(id('m13-diag-next'), found);
  });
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
    id('m13-pair-facts').textContent = '';
    clearTrial();
  }
  function clearTrial() {
    trial = undefined;
    renderDiagnosis();
  }
  tau('poc-relay').addEventListener('input', () => { relayEdited = true; });
  pairingCode.addEventListener('input', () => {
    let advance = false;
    clearPairing();
    try {
      const {fields, facts} = pairingCode.value.trim() ? readPairingCode(pairingCode.value) : {fields: {}};
      // A code naming its own relay replaces the relay field until a code without one, or none, restores it.
      if (fields.relay !== undefined) relayBeforeCode ??= tau('poc-relay').value;
      else if (relayBeforeCode !== undefined) [tau('poc-relay').value, relayBeforeCode] = [relayBeforeCode, undefined];
      for (const [field, value] of Object.entries(fields)) tau('poc-' + field).value = value;
      tau('poc-approve-existing').checked = tau('poc-approve-access').checked = false;
      showPairSummary(fields);
      advance = showPairFacts(fields, facts);
    } catch {
      const message = 'Check the pairing code or clear it to enter the details manually.';
      pairingCode.setCustomValidity(message);
      pairingStatus.textContent = message;
    } finally {
      updatePairAccess();
      // The fields were filled by the code, not typed: redraw what is drawn from them.
      showPairCommand();
    }
    if (advance) id('m4-pair-next').click();
  });
  pairName.addEventListener('input', () => { pairName.setCustomValidity(''); clearTrial(); });
  // What a v2 code says about the server: the access choice fills itself, the name is suggested
  // from the address, and a code whose command added this phone's key moves on by itself.
  function showPairFacts(fields, facts) {
    const note = id('m13-pair-facts');
    note.textContent = '';
    if (!facts) return false;
    tau('poc-elevation').value = facts.sudo ? 'sudo -n' : 'none';
    if (!pairName.value) pairName.value = suggestedName(fields.host);
    note.textContent = [
      facts.authorized ? 'The command added this phone’s key on the server.' : 'The command did not add this phone’s key. Copy the command again and run it as the same login.',
      facts.sudo ? 'Administrator access works without a password.' : diagnose({trial: {cause: 'sudo'}}).title + ' Farseed can read it, but needs passwordless sudo to install.',
    ].join(' ');
    return facts.authorized && Boolean(pairKeys) && (fields.relay !== undefined || validRelayUrl(tau('poc-relay').value));
  }
  function suggestedName(host) {
    const base = (/^\d+(?:\.\d+){3}$/.test(host) ? 'server' : host.split('.')[0]).replace(/[^A-Za-z0-9_-]/g, '-').slice(0, 56) || 'server';
    let name = base;
    // The name of a server still being ordered is taken too.
    for (let index = 2; target(name) || purchase().machine === name; index++) name = `${base}-${index}`;
    return name;
  }
  id('m4-pair-next').addEventListener('click', () => {
    const invalid = [pairingCode, ...['host', 'port', 'user', 'pin', 'relay', 'elevation'].map(field => tau('poc-' + field))]
      .find(field => !field.checkValidity());
    if (invalid) {
      invalid.reportValidity();
      return;
    }
    if (!pairName.value) pairName.value = suggestedName(pairValue('host'));
    go('pair-confirm');
  });
  // Connect server: the server is signed in to once, with the pasted pin and the key its command
  // authorized, and saved only when that reading comes back. A failure stays on this screen with
  // its cause and next step, and every detail stays editable.
  const trialTarget = () => ({machine: pairName.value, relay: tau('poc-relay').value, profile: tau('poc-profile').value,
    host: pairValue('host'), port: Number(pairValue('port')), user: pairValue('user'), elevation: pairValue('elevation'), pin: pairValue('pin')});
  function diagnosisContext() {
    const relay = tau('poc-relay').value;
    return {user: pairValue('user') || undefined, server: pairValue('host') ? `${pairValue('host')}:${pairValue('port')}` : undefined,
      relayKey: pairKeys?.relay_pubkey, relayHost: validRelayUrl(relay) ? relay.slice('wss://'.length).split('/')[0] : undefined};
  }
  function connect() {
    if (!ready || view !== 'pair-confirm' || trial?.status === 'testing' || enrollment || !pairingForm.reportValidity()) return;
    if (!nameFree(pairName.value)) return;
    trial = {request: crypto.randomUUID(), status: 'testing', target: trialTarget()};
    post?.({pair_trial: {request: trial.request, target: trial.target}});
    render();
  }
  function receiveTrial(data) {
    if (!ready || view !== 'pair-confirm' || trial?.status !== 'testing' || trial.request !== data.request) return;
    const health = savedReading(data.health);
    if (health?.state === 'read' && Number.isInteger(data.key_index)) {
      if (pairingForm.reportValidity() && enrollGuard(trial.target.machine, trial.target.relay)) {
        trial = {...trial, status: 'passed', health};
        post?.({poc_enroll: {target: trial.target, approve_existing: tau('poc-approve-existing').checked,
          approve_maintained_access: tau('poc-approve-access').checked, key_index: data.key_index}});
      } else trial = undefined;
    } else if (data.error === 'Machine name already in use. Choose a new name.') {
      trial = undefined;
      pairName.setCustomValidity(data.error);
      pairName.reportValidity();
    } else {
      // Details the worker refused before connecting are named as such, never as a dropped connection.
      const invalid = typeof data.error === 'string' && /^invalid (?:relay URL|target|server details)/.test(data.error);
      const input = data.refused ? {trial: data.refused} : {trial: {cause: invalid ? 'details' : 'connection'}};
      trial = {...trial, status: 'failed', found: diagnose(input, diagnosisContext()), saved: data.error ?? JSON.stringify(data.refused)};
    }
    render();
  }
  // A failure's one next step: a button that does it, or a command with its Copy button.
  // `act` does a button's action; the connect screen's by default.
  function renderNext(slot, found, act = pairAction) {
    const next = found?.next;
    const current = slot.firstElementChild;
    if (next?.action && !next.command && current?.dataset.nextAction === next.action && current.textContent === next.label) {
      current.onclick = () => act(next.action, found);
      return;
    }
    slot.replaceChildren();
    if (!next) return;
    if (next.command) {
      appendText(slot, 'pre', next.command).dataset.nextCommand = found.id;
      const button = appendText(slot, 'button', next.label);
      button.type = 'button';
      const status = appendText(slot, 'p', '');
      status.setAttribute('role', 'status');
      button.addEventListener('click', () => copy(next.command, status, 'Select and copy the command above.'));
      return;
    }
    const button = appendText(slot, 'button', next.label);
    button.type = 'button';
    button.dataset.nextAction = next.action;
    button.onclick = () => act(next.action, found);
  }
  function openRelayCheck(relay) {
    if (validRelayUrl(relay)) window.open(`https://${relay.slice('wss://'.length)}healthz`, '_blank', 'noopener');
  }
  function pairAction(action, found) {
    // Try again asks the form first, so a cleared approval is never signed in with.
    if (action === 'retry') connect();
    else if (['copy-pair-command', 'repair', 'edit-details'].includes(action)) {
      if (action === 'copy-pair-command') askPairingKeys();
      go('pair-connect');
    }
    else if (action === 'relay-check') openRelayCheck(tau('poc-relay').value);
    else if (action === 'copy-details') copy(detailsText(found, trial?.saved), id('m13-diagnosis-status'), 'Copy failed.');
  }
  // On a saved server's page: Check now, its first stopped service's log, or Re-pair this server.
  function serverAction(action, found) {
    if (action === 'retry') checkHealth([machine]);
    else if (action === 'view-log') {
      const stopped = healthView(machine).rows?.find(row => !row.active);
      if (stopped) showLog(stopped.unit);
    } else if (action === 'repair') {
      id('m12-access').open = true;
      id('m12-repair-open').click();
    } else if (action === 'relay-check') openRelayCheck(target(machine)?.relay);
    else if (action === 'copy-details') copy(detailsText(found), id('m13-health-status'), 'Copy failed.');
  }
  // The health card's problem, from the failure table: what happened, why, and one next step.
  function renderAdvice(view, session) {
    const box = id('m13-health-advice');
    const found = session ? undefined : diagnose({health: view}, {user: target(machine)?.user,
      server: target(machine) ? `${target(machine).host}:${target(machine).port}` : undefined});
    box.hidden = !found;
    box.dataset.cause = found?.id ?? '';
    id('m13-health-status').textContent = '';
    if (!found) return;
    id('m13-health-title').textContent = found.title;
    id('m13-health-cause').textContent = found.cause;
    renderNext(id('m13-health-next'), found, serverAction);
  }
  id('m13-health-copy').addEventListener('click', () => {
    const found = diagnose({health: healthView(machine)});
    if (found) copy(detailsText(found), id('m13-health-status'), 'Copy failed. Select the text above.');
  });
  function renderDiagnosis() {
    const box = id('m13-diagnosis');
    const found = trial?.status === 'failed' ? trial.found : undefined;
    const button = id('m13-connect');
    button.disabled = trial?.status === 'testing' || trial?.status === 'passed' || Boolean(enrollment);
    button.textContent = button.disabled ? 'Connecting…' : found ? 'Try again' : 'Connect server';
    const shown = JSON.stringify(found ?? null);
    if (box.dataset.shown === shown) return;
    box.dataset.shown = shown;
    box.hidden = !found;
    box.dataset.cause = found?.id ?? '';
    id('m13-diagnosis-status').textContent = '';
    if (!found) return;
    id('m13-diagnosis-title').textContent = found.title;
    id('m13-diagnosis-cause').textContent = found.cause;
    id('m13-diagnosis-details').textContent = found.details;
    renderNext(id('m13-diagnosis-next'), found);
  }
  id('m13-diagnosis-copy').addEventListener('click', () => {
    if (trial?.found) copy(detailsText(trial.found, trial.saved), id('m13-diagnosis-status'), 'Copy failed. Select the text above.');
  });
  pairingForm.addEventListener('keydown', event => {
    if (view === 'pair-connect' && event.key === 'Enter' && event.target instanceof HTMLInputElement) {
      event.preventDefault();
      if (![pairRelay, pairTarget].includes(event.target)) id('m4-pair-next').click();
    }
  });
  document.addEventListener('invalid', event => {
    for (let fold = event.target.closest('details'); fold; fold = fold.parentElement.closest('details')) fold.open = true;
  }, true);

  const creditAmount = tau('credit-amount');
  const setCreditAmount = () => {
    const amount = Number(document.querySelector('[name="credit-preset"]:checked')?.value);
    // Before the first top-up only the sat amount is known. The presets are estimates.
    const sat = Math.round(amount / (creditUsdPerSat(report.credit) ?? 1 / 2000));
    creditAmount.value = Math.min(Number(creditAmount.max), Math.max(Number(creditAmount.min), sat));
    creditAmount.dispatchEvent(new Event('input', {bubbles: true}));
  };
  document.querySelectorAll('[name="credit-preset"]').forEach(radio => radio.addEventListener('change', setCreditAmount));
  setupTheme();

  function sync(store, seedCeremony, restoreMode) {
    report = store;
    if (store.credit_checked || store.credit_error || store.state !== 'unlocked') creditReading = false;
    ceremony = Boolean(seedCeremony);
    restoring = Boolean(restoreMode);
    ready = store.state === 'unlocked' && !ceremony;
    if (['locked', 'unlocked', 'refused'].includes(store.state)) welcomed = true;
    if (!ready) {
      bundleDialog.close();
      if (store.state !== 'unlocked') {
        reopening = true;
        view = 'home';
        gateFlow = null;
        path = undefined;
        machine = undefined;
        draft = undefined;
        startAttempt = undefined;
        finishing = undefined;
        enrollment = undefined;
        pendingRoute = undefined;
        activeSessionIdentity = undefined;
        reviewRequested = false;
        topUp = false;
        topUpBaseline = 0;
        restoringInference = false;
        creditWait = undefined;
        reviewingKeys = false;
        notice = '';
        choices.clear();
        shownFor = '';
        showChoices();
        pairingCode.value = '';
        clearPairing();
        updatePairAccess();
        vault = undefined;
        fleet = emptyFleet();
        healthRequests.clear();
        attempted.clear();
        healthQueue = [];
        homeChecked = false;
        log = undefined;
        points.clear();
        pointRequests.clear();
        pointResults.clear();
        guidedSelections.clear();
        t3link.clear();
        keyFor = undefined;
        for (const slot of Object.values(connectSlots).flat().map(id)) clearSlot(slot);
        viewMissing.clear();
        untold.clear();
        for (const card of [rollbackCard, guidedCard, guidedGate, workRollbackCard, readyRollbackCard]) {
          card.hidden = true;
          card.replaceChildren();
          delete card.dataset.shown;
        }
        closeApproval();
        id('m12-devices-status').textContent = '';
        forgetDeviceRequests();
        // A read one keeps a server removed from the list in view until the lock.
        for (const [name, unread] of lostEdits) if (!unread || store.state === 'none') lostEdits.delete(name);
        if (store.state === 'none') lostAdd = false;
        deviceViews.clear();
        accessNotes.clear();
        keyCheck = undefined;
        repairing = addReview = requestList = undefined;
        for (const field of ['m12-repair-code', 'm12-add-code', 'm12-request-list', 'm12-request-code']) id(field).value = '';
        relayBeforeCode = undefined;
        relayEdited = false;
        pairKeys = keysRequest = trial = installAfterAi = undefined;
        id('m13-diag-code').value = '';
        if (store.state === 'none') {
          try { localStorage.removeItem(fleetKey); } catch { /* Storage is unavailable. */ }
        }
        for (const name of ['m2-machine-name', 'm2-machine-summary', 'm2-machine-latest', 'm2-machine-tools',
          'm2-active-work', 'm10-end-session', 'm4-server-connection', 'm8-backup-latest', 'remove-server-title',
          'm8-remove-summary', 'm8-remove-steps', 'm8-remove-keys']) id(name)?.replaceChildren();
        delete id('m8-remove-steps').dataset.shown;
      }
      return;
    }
    remember();
    // The report of a worker that is still reconciling names no servers.
    if (lostAdd && report.poc_targets) {
      for (const server of targets()) lostEdits.set(server.machine, true);
      lostAdd = false;
    }
    if (pendingRoute && target(pendingRoute.name)) pendingRoute = undefined;

    if (enrollment && target(enrollment)) {
      // Saved after its connection test: the server's page opens with the reading that test took.
      machine = enrollment;
      enrollment = undefined;
      if (trial?.health && trial.target.machine === machine) {
        fleet.known.set(machine, {...known(machine), health: trial.health});
        writeFleet();
      }
      trial = undefined;
      pairingCode.value = '';
      clearPairing();
      updatePairAccess();
      path = 'pair';
      draft = undefined;
      view = 'machine-detail';
    }
    if (store.page_error_step === 'machine' && (store.error || store.store_error)) {
      if (enrollment && store.error === 'The key in the pairing command is out of date. Copy the command again and run it on the server.') {
        askPairingKeys();
        showPairCommand();
        view = 'pair-connect';
      }
      enrollment = pendingRoute = undefined;
      if (trial?.status === 'passed') trial = undefined;
    }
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
      } else if (reopening && view === 'home' && creditInvoicePending(store.credit?.invoices?.at(-1))) {
        // An invoice that is unpaid, or paid and not yet confirmed, comes back with Check now.
        machine = active?.bound_set[0];
        topUp = true;
        topUpBaseline = (store.credit?.invoices ?? []).filter(item => item.outcome === 'paid').length;
        view = 'ai-credit';
      } else if (active && view === 'home' && active.identity !== activeSessionIdentity) {
        machine = active.bound_set[0];
        view = 'installing';
      } else if (reopening && view === 'home' && !restoring) {
        // A vault holding credit goes to the AI, which waits for the balance. Any other vault opens
        // on Home: renting, connecting and the standard setup need no AI, and none is asked for.
        if (store.poc_configuration?.key_set || store.credit?.account) view = 'ai-chat';
      }
      activeSessionIdentity = active?.identity;
      reopening = false;
    }
    if (path === 'rent' && ['rent-confirm', 'rent-pay'].includes(view) && !rental?.active()) {
      if (purchaseOpen()) {
        machine = purchase().machine;
        if (draft) draft.machine = machine;
        view = purchase().phase === 'terms_changed' ? 'rent-confirm' : 'rent-pay';
      } else if (view === 'rent-pay') {
        if (purchase().phase === 'handed_off' && purchase().machine) {
          setUpRented(purchase().machine);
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
    // Credit bought for a stopped task, or an own key entered for it: back to its screen, and it goes on.
    if (view === 'ai-credit' && creditWait && ((creditWait.ownKey && ownKeySet()) ||
        (report.credit?.can_start && !creditInvoicePending(report.credit.invoices?.at(-1)) &&
        report.credit.invoices.filter(item => item.outcome === 'paid').length > topUpBaseline))) {
      const {goOn} = creditWait;
      creditWait = undefined;
      topUp = false;
      topUpBaseline = 0;
      view = 'installing';
      goOn();
    }
    if (view === 'ai-credit' && !topUp && !gateFlow && (restoringInference ? inferenceRestored : funded())) {
      restoringInference = false;
      view = 'installing';
    }
    advanceFinish();
    endKeyWork();
    // A question for T3 Code or a key for Hermes that waited for a session to end goes on.
    if (ready) t3link.pump();
    advanceKey();
    if (view === 'installing' && workOutcome(machine).task?.verdict?.startsWith('Delivered (')) {
      view = 'ready';
    }
    if (view === 'remove-server' && !target(machine)) view = 'home';
    followServer(true);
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
    if (view === 'rent-server' && !catalogueRequested && tau('provider-selection-form').hidden && !waiting() &&
        !tau('provider-catalogue').disabled && !tau('provider-catalogue').hidden) {
      catalogueRequested = true;
      tau('provider-catalogue').click();
    }
  }
  tau('provider-offer').addEventListener('input', updateOffers);

  function renderBundle() {
    const selected = selectTools();
    // A rental the chat asked for is set up for that request, not the bundle: the row says so.
    id('m4-bundle-summary').previousElementSibling.textContent = chatRequest ? 'Your goal, from the chat' : 'Standard AI Bundle';
    id('m4-edit-bundle').hidden = Boolean(chatRequest);
    id('m4-bundle-ai').textContent = chatRequest || custom.value.trim() ? 'An AI does this setup: you need prepaid credit or your own AI key.' : 'Fixed steps. No AI and no credit needed.';
    if (chatRequest) {
      id('m4-bundle-summary').textContent = `“${chatRequest.length > 140 ? chatRequest.slice(0, 139) + '…' : chatRequest}” You can edit it once the server is ready.`;
      return;
    }
    // The default tools by name, and how many more; any other choice by its names.
    const more = selected.length - defaultGuidedBundleIds.length;
    id('m4-bundle-summary').textContent = more > 1 && defaultGuidedBundleIds.every(tool => selected.some(item => item.id === tool))
      ? `Hermes and T3 Code (default) + ${more} more tools`
      : selected.map(tool => tool.name).join(', ');
  }

  function snapshotFinding(task, action = goalAction(task?.goal)) {
    if (task?.summary || !task?.verdict?.startsWith('Delivered (')) return;
    if (action === 'restore' && !newSnapshot(task, true)) return 'The checks did not confirm a new before-restore copy.';
    if (action === 'backup' && !latestBackup([task])) return 'The checks did not confirm a new settings backup.';
  }

  // A server's free health reading: asked for one server at a time, so a relay is never
  // dialled faster than it accepts.
  const healthView = name => assess(known(name).health, Date.now(),
    Object.entries(known(name).tools).filter(([, how]) => how === 'service').map(([tool]) => tool));
  const checking = name => healthQueue.includes(name) || [...healthRequests.values()].some(item => item.machine === name && !item.unit);
  const readable = name => ready && !waiting() && target(name) && !work(name).session &&
    !removed(name) && keyFor?.machine !== name;
  const due = name => {
    const age = Date.now() - (known(name).health?.checked_utc ?? 0) * 1000;
    return age >= refreshEvery || age < -60000;
  };
  // A read of either kind that is on its way to this server.
  const reading = name => t3link.open(name) || [...healthRequests.values()].some(item => item.machine === name);
  // When each server was last read without a tap: a read that fails is not asked again at once.
  const attempted = new Map();
  function ask(name, unit) {
    const request = crypto.randomUUID();
    healthRequests.set(request, {machine: name, unit, sent: Date.now()});
    if (!unit) attempted.set(name, Date.now());
    post?.({server_health: {machine: name, request, ...(unit && {unit})}});
  }
  // One health read at a time, and one read of any kind on a server: a log read and a health
  // read wait for each other, and both wait for a restore-point step.
  function pumpHealth() {
    for (const [request, item] of healthRequests) if (Date.now() - item.sent > 90000) healthRequests.delete(request);
    if (log?.waiting) {
      if (!readable(log.machine)) log = {...log, pending: false, waiting: false, error: 'The log could not be read. Try again.'};
      else if (!reading(log.machine) && !stepOpen(log.machine)) {
        log = {...log, waiting: false};
        ask(log.machine, log.unit);
      }
    }
    healthQueue = healthQueue.filter(name => readable(name) && !stepOpen(name));
    // A key step waiting for its server, or for every server, goes before the next health read.
    const keyStepWaits = name => [...deviceRequests.values()].some(item => item.held && (!item.machine || item.machine === name));
    const next = [...healthRequests.values()].some(item => !item.unit) ? -1 : healthQueue.findIndex(name => !reading(name) && !keyStepWaits(name));
    if (next >= 0) ask(healthQueue.splice(next, 1)[0]);
    pumpPoints();
    pumpDevices();
    t3link.pump();
    advanceKey();
  }
  const autoCheck = names => checkHealth(names.filter(name => Math.abs(Date.now() - (attempted.get(name) ?? 0)) >= 15000));
  function checkHealth(names) {
    for (const name of names) if (readable(name) && !checking(name) && !stepOpen(name)) healthQueue.push(name);
    pumpHealth();
  }
  function resetHealth(name) {
    // A read already in flight still owns the connection, but its answer is too old.
    for (const item of healthRequests.values()) if (item.machine === name) item.obsolete = true;
    known(name).health = undefined;
    attempted.delete(name);
    writeFleet();
  }
  function receiveHealth(data) {
    const asked = healthRequests.get(data.request);
    if (!asked || !ready) return;
    healthRequests.delete(data.request);
    if (asked.unit) {
      if (log?.machine === asked.machine && log.unit === asked.unit) {
        log = {...log, pending: false, ...(data.log && Array.isArray(data.log.lines)
          ? {lines: data.log.lines.filter(line => typeof line === 'string'), truncated: data.log.truncated === true}
          : {error: data.error === 'busy' ? 'A work session is open on this server. Its log can be read when the session ends.'
            : typeof data.error === 'string' && data.error.length < 200 ? data.error : 'The log could not be read. Try again.'})};
      }
    } else {
      const reading = savedReading(data.health);
      if (reading && !asked.obsolete && target(asked.machine)) {
        fleet.known.set(asked.machine, {...known(asked.machine), health: reading});
        writeFleet();
      }
    }
    pumpHealth();
    render();
  }
  function showLog(unit) {
    if (!readable(machine) || log?.pending || stepOpen(machine)) return;
    log = {machine, unit, pending: true, waiting: true};
    pumpHealth();
    render();
  }
  // A reading is refreshed for the open server once a minute, while the page is seen and online.
  // The page's one-second timer calls this; the ages on screen move every five seconds.
  let lastTick = 0;
  function tickHealth() {
    if (!ready || document.visibilityState !== 'visible' || Math.abs(Date.now() - lastTick) < 5000) return;
    lastTick = Date.now();
    if (navigator.onLine) autoCheck(view === 'machine-detail' && due(machine) ? [machine] : []);
    else pumpHealth();
    tickPoints();
    t3link.tick(['machine-detail', 'ready'].includes(view) ? machine : undefined);
    advanceKey();
    if (finishing) return refresh();
    if (['home', 'ai-chat', 'machine-detail', 'installing', 'ready'].includes(view)) render();
  }
  id('m11-check-now').addEventListener('click', () => checkHealth([machine]));
  id('m11-check-all').addEventListener('click', () => checkHealth(targets().map(server => server.machine)));
  id('m11-log-close').addEventListener('click', () => { log = undefined; render(); });
  id('m11-log-end').addEventListener('click', () => {
    const lines = id('m11-log-lines');
    lines.scrollTop = lines.scrollHeight;
    lines.focus({preventScroll: true});
  });
  id('m11-log-copy').addEventListener('click', () => copy((log?.lines ?? []).join('\n'), id('m11-log-copied'), 'Copy failed. Select the log text and copy it.'));
  document.addEventListener('click', event => {
    const menu = id('m11-switcher');
    if (!menu.hidden && !menu.contains(event.target) && !id('m4-header-name').contains(event.target)) menu.hidden = true;
  });
  document.addEventListener('keydown', event => { if (event.key === 'Escape') id('m11-switcher').hidden = true; });

  // Device keys. Every step is a closed one on the login's own authorized_keys: no AI request.
  // A server takes one fixed session at a time, so a step that signs in waits for a health read
  // on its server, or on any server when it goes to all of them, and holds health reads off.
  const signsIn = kind => ['keys', 'rotate', 'repair', 'authorize', 'revoke'].includes(kind);
  // T3 Code's connection, and the AI key for Hermes: the steps between a finished setup and an answer.
  const connectSlots = {ready: ['t3-ready', 'hermes-key-ready'], 'machine-detail': ['t3-server', 'hermes-key-server']};
  const finished = task => Boolean(task?.verdict) || ['complete', 'abandoned'].includes(task?.status);
  const t3link = createConnect({
    post: message => post?.(message),
    refresh: () => { pumpHealth(); render(); },
    session: name => work(name).session?.identity,
    endSession: identity => endSession(identity),
    busy: name => !target(name) || waiting() || keyFor?.machine === name || stepOpen(name) || [...healthRequests.values()].some(item => item.machine === name),
  });
  function clearSlot(slot) {
    slot.hidden = true;
    slot.replaceChildren();
    delete slot.dataset.shown;
  }
  const works = (name, tool) => states(name).some(item => item.id === tool && item.how === 'service');
  // Draws both cards of a screen and returns the control that connects or opens T3 Code. `sound` is
  // false while the screen names a problem that comes first.
  function renderConnect(screen, server, session, task, sound = true) {
    const [t3, key] = connectSlots[screen].map(id);
    const shown = Boolean(server && sound && !server.control_center_started);
    const unfinished = session && !finished(task) ? 'Wait until the open work on this server has ended.' : undefined;
    let next;
    if (shown && works(machine, 't3code')) {
      t3.hidden = false;
      next = t3link.render(t3, machine, unfinished);
    } else if (shown && screen === 'machine-detail' && provenIds(machine).length && !session) renderAddT3(t3);
    else clearSlot(t3);
    if (shown && works(machine, 'hermes')) renderHermesKey(key, server, session, unfinished);
    else clearSlot(key);
    return next;
  }
  // A server that was set up before T3 Code was a tool gets it by a setup of its own.
  function renderAddT3(slot) {
    const able = !cannotRun(machine, 't3code');
    const shown = JSON.stringify([machine, able, readable(machine)]);
    slot.hidden = false;
    if (slot.dataset.shown === shown) return;
    slot.dataset.shown = shown;
    slot.replaceChildren();
    appendText(slot, 'h2', 'Talk to your agents in T3 Code');
    if (!able) {
      appendText(slot, 'p', 'T3 Code is not supported on this server.');
      return;
    }
    appendText(slot, 'p', 'T3 Code is an app for your phone and computer. Farseed can add it to this server with its fixed steps, without AI credit. What already works stays, a restore point is saved first, and you approve what is new.');
    const add = appendText(slot, 'button', 'Add T3 Code');
    add.type = 'button';
    add.dataset.addT3 = '';
    add.disabled = !readable(machine);
    add.addEventListener('click', () => {
      if (!readable(machine)) return;
      startAttempt = undefined;
      draft = guidedDraft(machine, 'bundle', ['t3code']);
      prepareWork();
    });
  }
  function renderHermesKey(slot, server, session, unfinished) {
    const given = Boolean(server.hermes_key_given);
    const credit = report.credit;
    const unread = Boolean(credit?.account) && credit.balance === null && !report.credit_error;
    const model = aiDefaults?.()?.model;
    const starting = keyFor?.machine === machine;
    const shown = JSON.stringify([machine, given, credit?.can_start, unread, model, starting, server.ai_key_refusal, server.ai_key_limit_usd, session?.identity, unfinished]);
    slot.hidden = false;
    if (slot.dataset.shown === shown) return;
    slot.dataset.shown = shown;
    slot.replaceChildren();
    appendText(slot, 'h2', given ? 'Hermes has an AI key' : 'Give Hermes an AI key');
    const again = works(machine, 't3code') ? ' T3 Code on this server starts again once for a new key.' : '';
    if (given) appendText(slot, 'p', 'Your AI credit pays for what Hermes uses, up to the monthly limit you approved. A new key would take the place of the one Hermes uses now.' + again);
    else {
      appendText(slot, 'p', `Hermes needs an AI connection before it can answer. Farseed can make a key for it that your AI credit pays: at most ${server.ai_key_limit_usd} USD a month, and you approve it first. No AI chat is needed.`);
      appendText(slot, 'p', `${model ? `Hermes then uses the AI model ${model}. ` : ''}If you already connected Hermes to an AI yourself, the key takes that connection’s place.${again}`).className = 'hint';
    }
    const refusal = server.ai_key_refusal ?? unfinished ?? (model ? undefined : 'This Farseed page offers no AI credit, so it cannot make a key.');
    if (refusal) {
      appendText(slot, 'p', refusal);
      return;
    }
    if (starting) {
      appendText(slot, 'p', session ? 'Ending the finished work session…' : 'Starting…').setAttribute('role', 'status');
      return;
    }
    if (unread) appendText(slot, 'p', 'Reading your AI credit…').className = 'hint';
    else if (!credit?.can_start) appendText(slot, 'p', 'This needs AI credit, and there is none left to use.');
    const button = appendText(slot, 'button', credit?.can_start || unread ? given ? 'Make a new key' : 'Give Hermes an AI key' : 'Add AI credit');
    button.type = 'button';
    button.dataset.hermesKey = '';
    button.disabled = unread;
    button.addEventListener('click', () => {
      button.disabled = true;
      if (report.credit?.can_start) giveHermesKey(machine);
      else addCredit(machine, () => giveHermesKey(machine));
    });
  }
  // The server whose Hermes gets a key, until its finished session has ended and the work can start.
  let keyFor;
  function giveHermesKey(name) {
    const {session, task} = work(name);
    if (session && !finished(task)) return;
    keyFor = {machine: name, report};
    if (session) endSession(session.identity);
    advanceKey();
    refresh();
  }
  function advanceKey() {
    if (!keyFor) return;
    const name = keyFor.machine;
    if (work(name).session) {
      if (report !== keyFor.report && report.error) keyFor = undefined;
      return;
    }
    if (!ready || !target(name) || waiting() || reading(name) || stepOpen(name)) return;
    keyFor = undefined;
    const {chat_endpoint: endpoint, model} = aiDefaults();
    startWork(name);
    post?.({credit_request: {action: 'start', machine: name, goal: hermesKeyGoal, document_source: null,
      template: standardSetup, options: {[hermesKeyOption]: true}, endpoint, model}});
  }
  // The key's work holds nothing open once it is done or declined, so its session ends by itself.
  let endedKeyWork;
  function endKeyWork() {
    const {session, task} = work(machine);
    if (task?.goal !== hermesKeyGoal || !finished(task)) return;
    if (view === 'installing' && task.status === 'abandoned') showServer(machine);
    if (session && endedKeyWork !== session.identity) endSession(endedKeyWork = session.identity);
  }

  const deviceStep = name => [...deviceRequests.values()].some(item => !item.held && signsIn(item.kind) && (!item.machine || item.machine === name));
  function pumpDevices() {
    for (const [request, item] of deviceRequests) {
      if (!item.held || (item.machine ? reading(item.machine) : healthRequests.size)) continue;
      deviceRequests.set(request, {kind: item.kind, machine: item.machine, edits: item.edits});
      post?.({devices: {ask: item.held, request}});
    }
  }
  function askDevices(ask, machineName) {
    const request = crypto.randomUUID();
    deviceRequests.set(request, {kind: ask.kind, machine: machineName,
      ...(signsIn(ask.kind) && {held: ask}),
      ...(['rotate', 'revoke'].includes(ask.kind) && {edits: [ask.machine]}),
      ...(ask.kind === 'inspect' && {code: ask.code}), ...(ask.kind === 'preview' && {list: ask.list})});
    if (signsIn(ask.kind)) pumpDevices();
    else post?.({devices: {ask, request}});
    return request;
  }
  // The servers with a key edit whose answer was lost with the vault's lock or the app's reopening:
  // true until that server's key list is read. Nothing shows them while the vault is locked.
  const lostEdits = new Map();
  // An added device's request is matched against the saved servers when it runs, so its lost answer
  // marks all of them, as the next report names them.
  let lostAdd = false;
  const lostEdit = 'A device key change was under way when Farseed was locked or reopened, so its result was not seen. It may have been made.';
  function forgetDeviceRequests() {
    // One still held here was never sent.
    for (const item of deviceRequests.values()) if (!item.held) {
      for (const name of item.edits ?? []) lostEdits.set(name, true);
      lostAdd ||= item.kind === 'authorize';
    }
    deviceRequests.clear();
  }
  function keysRead(name, keys) {
    deviceViews.set(name, keys);
    if (lostEdits.has(name)) lostEdits.set(name, false);
  }
  // An edit the server did not confirm is never sent again; the key list read afterwards is shown.
  const unconfirmed = done => `may have been ${done}, but the server did not confirm it, so it was not sent again. Check its devices before you try again`;
  const devicesBusy = name => [...deviceRequests.values()].some(item => !name || item.machine === name || signsIn(item.kind) && !item.machine);
  // A revocation removes only the Farseed lines shown; keys under the label it did not show stay,
  // each named by the key the line holds.
  const revoked = (label, left) => {
    if (!Array.isArray(left) || !left.length) return 'removed the Farseed lines shown';
    const one = left.length === 1;
    const named = left.map(line => line.matches ? line.fingerprint : `${line.key ?? 'a key that is not Ed25519'}, whose tag names ${line.fingerprint}`).join('; ');
    return `the Farseed lines shown were removed. ${one ? 'Another key' : `${left.length} other keys`} under ${label} ${one ? 'is' : 'are'} still on this server and ${one ? 'was' : 'were'} left as ${one ? 'it was' : 'they were'}: ${named}`;
  };
  // A server removed from the list stays in the vault, with any removal 1.0.0 saved for it. While
  // one waits, or after a key edit whose answer was lost, Devices lists that server and Show devices
  // reads it, but nothing is revoked there.
  const devicesListed = name => !removed(name) || Boolean(report.revocations?.[name]?.length) || lostEdits.has(name);
  const said = (data, fallback) => typeof data.error === 'string' && data.error.length < 300 ? data.error : fallback;
  function receiveDevices(data) {
    const asked = deviceRequests.get(data.request);
    if (!asked || !ready) return;
    deviceRequests.delete(data.request);
    pumpHealth();
    const name = asked.machine;
    if (asked.kind === 'keys') {
      if (data.keys) keysRead(name, data.keys);
      else deviceViews.set(name, {error: said(data, 'The keys could not be read.'), host_key: data.host_key});
    } else if (asked.kind === 'rotate') {
      accessNotes.set(name, data.error ? ['warn', data.error] : ['ok', data.untagged_left
        ? `The key was rotated. Its new fingerprint is ${data.fingerprint}. Lines without a Farseed tag were left as they were; remove the old key ${data.old_fingerprint} by hand if it is one of them.`
        : `The key was rotated. Its new fingerprint is ${data.fingerprint}. No Farseed key line holds the old key any more.`]);
      if (data.keys) keysRead(name, data.keys);
    } else if (asked.kind === 'repair') {
      if (data.error) accessNotes.set(name, ['warn', data.error]);
      else {
        accessNotes.set(name, ['ok', 'The server was re-paired with the new fingerprint. Its history is kept.']);
        repairing = undefined;
        id('m12-repair-code').value = '';
        fleet.known.set(name, {...known(name), health: undefined});
        writeFleet();
        checkHealth([name]);
      }
    } else if (asked.kind === 'inspect') {
      addReview = data.inspect ? {...data.inspect, code: asked.code} : {error: said(data, 'This access request could not be read.')};
      if (addReview.error) id('m12-devices-status').textContent = addReview.error;
    } else if (asked.kind === 'authorize') {
      addReview = {...addReview, done: data};
      id('m12-devices-status').textContent = data.error ? said(data, 'The device could not be added.')
        : (data.servers ?? []).map(server => `${server.machine}: ${server.added ? 'added' : server.uncertain ? unconfirmed('added') : server.refused}`).join(' · ') +
          (typeof data.relay_note === 'string' ? ` ${data.relay_note}` : '');
      for (const server of data.servers ?? []) if (server.keys) keysRead(server.machine, server.keys);
    } else if (asked.kind === 'revoke') {
      id('m12-devices-status').textContent = data.error ? data.error
        : (data.servers ?? []).map(server => `${server.machine}: ${server.removed ? revoked(data.revoked, server.left) : server.uncertain ? unconfirmed('removed') : server.refused}`).join(' · ');
      for (const server of data.servers ?? []) if (server.keys) keysRead(server.machine, server.keys);
    } else if (asked.kind === 'preview') {
      requestList = data.preview ? {servers: data.preview, list: asked.list} : {error: said(data, 'This server list could not be read.')};
    } else if (asked.kind === 'adopt') {
      requestList = {...requestList, adopted: !data.error, error: data.error};
    } else if (asked.kind === 'request') {
      requestList = {...requestList, code: data.code, error: data.error};
    }
    render();
  }
  function renderAccess(server, session, initial) {
    const fold = id('m12-access');
    const hostKey = Boolean(server) && known(machine).health?.reason === 'host_key';
    // A new server whose identity changed can be re-paired before its first install.
    const held = server?.host_key_hold;
    fold.hidden = !server || (initial && !hostKey && !held);
    if (fold.hidden) return;
    if ((hostKey || held) && !repairing) fold.open = true;
    // A restored rental waits for its provider's word on its host keys; the vault says when it has it.
    if (keyCheck === machine) {
      if (!held) accessNotes.set(machine, ['ok', 'The provider confirmed this server’s host keys.']);
      else if (report.page_error_step === 'machine' && report.error) accessNotes.set(machine, ['warn', said(report, held)]);
      if (accessNotes.has(machine)) keyCheck = undefined;
    }
    const busy = devicesBusy(machine) || keyCheck === machine;
    const verify = id('m12-verify-keys');
    verify.hidden = !server.host_key_check;
    verify.disabled = busy || !navigator.onLine;
    const note = accessNotes.get(machine);
    id('m12-access-state').textContent = busy ? 'Working on this server’s keys…'
      : note ? note[1] : held ? held : hostKey ? 'This server answered with a different host key, so nothing was sent. If you reinstalled it, re-pair it with a fresh pairing code. There is no button that trusts a new key without one.' : lostEdits.get(machine) ? `${lostEdit} Show devices in Vault settings before you try again.` : '';
    id('m12-access-state').dataset.tone = note?.[0] ?? (hostKey || held || lostEdits.get(machine) ? 'warn' : '');
    const rotate = id('m12-rotate');
    rotate.disabled = busy || Boolean(session) || !navigator.onLine || hostKey || Boolean(held);
    rotate.hidden = Boolean(report.restored);
    id('m12-repair').hidden = repairing?.machine !== machine;
    id('m12-repair-open').hidden = repairing?.machine === machine;
    id('m12-repair-open').disabled = Boolean(session);
    const compare = id('m12-repair-compare');
    const shown = repairing?.machine === machine && repairing.target;
    compare.hidden = id('m12-repair-confirm').hidden = !shown;
    if (shown) {
      id('m12-repair-old').textContent = target(machine)?.pin ?? '';
      id('m12-repair-new').textContent = repairing.target.pin;
      id('m12-repair-address').textContent = `${repairing.target.host}:${repairing.target.port}`;
      id('m12-repair-confirm').disabled = busy || Boolean(session);
    }
  }
  id('m12-rotate').addEventListener('click', () => {
    if (!readable(machine) || devicesBusy(machine)) return;
    accessNotes.delete(machine);
    askDevices({kind: 'rotate', machine}, machine);
    render();
  });
  id('m12-verify-keys').addEventListener('click', () => {
    accessNotes.delete(machine);
    keyCheck = machine;
    post?.({provider_request: {action: 'verify_host_keys', machine}});
    render();
  });
  id('m12-repair-open').addEventListener('click', () => {
    const attempt = {machine};
    repairing = attempt;
    accessNotes.delete(machine);
    render();
    const field = id('m12-repair-code');
    const previous = document.activeElement;
    field.focus();
    // Opening the details and revealing the field can take a frame in the browser.
    requestAnimationFrame(() => {
      if (repairing === attempt && view === 'machine-detail' && id('m12-access').open
        && (document.activeElement === previous || document.activeElement === body)) field.focus();
    });
  });
  id('m12-repair-check').addEventListener('click', () => {
    const saved = target(machine);
    if (!saved) return;
    try {
      const code = parsePairingCode(id('m12-repair-code').value);
      repairing = {machine, target: {machine, relay: code.relay ?? saved.relay, profile: saved.profile, host: code.host, port: code.port,
        user: code.user, elevation: saved.elevation, pin: code.pin}};
      accessNotes.delete(machine);
      if (code.user !== saved.user) accessNotes.set(machine, ['warn', 'This pairing code is for another login. Pair it as a new server.']);
      else if (code.pin === saved.pin && code.host === saved.host && code.port === saved.port) accessNotes.set(machine, ['warn', 'This pairing code matches the saved server, so there is nothing to re-pair.']);
    } catch {
      repairing = {machine};
      accessNotes.set(machine, ['warn', 'This is not a pairing code. Paste the whole line the pairing command printed.']);
    }
    render();
  });
  id('m12-repair-confirm').addEventListener('click', () => {
    if (!repairing?.target || devicesBusy(machine)) return;
    askDevices({kind: 'repair', target: repairing.target}, machine);
    render();
  });
  function renderDevices() {
    const list = id('m12-devices-servers');
    const label = Object.values(Object.fromEntries(deviceViews)).find(view => view?.this_label)?.this_label;
    id('m12-devices-this').textContent = label ? `This device is named ${label} on your servers.` : 'Show devices to see which devices can sign in to each server.';
    id('m12-devices-check').disabled = !ready || devicesBusy() || !targets().length;
    const rows = targets().filter(server => devicesListed(server.machine)).map(server => {
      const name = server.machine;
      const hidden = removed(name);
      const section = document.createElement('section');
      section.className = 'device-server';
      section.dataset.deviceServer = name;
      appendText(section, 'h3', name);
      const view = deviceViews.get(name);
      const items = document.createElement('ul');
      items.className = 'tool-status';
      if (hidden) appendText(items, 'li', `Removed from your list. It is shown here until ${report.revocations?.[name]?.length ? 'the removal below is cleared' : 'you lock the vault after its key list was read'}; Show devices reads it and changes nothing.`);
      if (lostEdits.get(name)) appendText(items, 'li', `${lostEdit} Show devices reads what this server holds.`);
      if (view?.error) appendText(items, 'li', view.error);
      for (const line of view?.tagged ?? []) {
        const signin = typeof line.last_signin === 'string' && /^[0-9T:+-]{1,32}$/.test(line.last_signin) ? line.last_signin : 'Not available';
        const row = appendText(items, 'li', `${line.label}${line.this_device ? ' · This device' : ''} · ${line.fingerprint}${line.matches ? '' : ` · key does not match its tag: the line holds ${line.key ?? 'a key that is not Ed25519'}. Farseed leaves it; remove it on the server by hand`} · Last sign-in: ${signin}`);
        row.dataset.deviceLabel = line.label;
        if (!hidden && line.matches && !line.this_device && line.label !== view.this_label) {
          const revoke = document.createElement('button');
          revoke.type = 'button';
          revoke.textContent = `Revoke ${line.label}`;
          revoke.dataset.revoke = line.label;
          revoke.disabled = devicesBusy();
          revoke.addEventListener('click', () => {
            if (devicesBusy()) return;
            // Only this server, and only the keys shown here under the label on lines whose tag names
            // them, by the key each line holds: what the edit selects by and the result is confirmed by.
            const fingerprints = view.tagged.filter(shown => shown.label === line.label && shown.matches && shown.key).map(shown => shown.key);
            askDevices({kind: 'revoke', label: line.label, machine: name, fingerprints});
            render();
          });
          row.append(' ', revoke);
        }
      }
      if (view && !view.error) appendText(items, 'li', `${view.untagged} other line${view.untagged === 1 ? '' : 's'} in authorized_keys, left untouched`);
      if (typeof view?.unsettled === 'string') appendText(items, 'li', view.unsettled);
      // Saved by 1.0.0 for a server that did not answer. It names no keys, so it never runs; a
      // read of the server that shows no line under the label settles it.
      for (const pending of report.revocations?.[name] ?? []) appendText(items, 'li', `${pending}: a removal an earlier version saved for later. It never runs by itself. ${hidden
        ? `To revoke the ${pending} keys here, put this server back in your list from Vault settings`
        : `Revoke the ${pending} keys shown on this server from their rows`}; once Show devices finds none here, this entry is cleared.`);
      const sessions = (report.sessions ?? []).filter(session => session.bound_set?.includes(name));
      for (const session of sessions.slice(-3)) {
        const state = ['ended', 'running'].includes(session.session_state) ? session.session_state : 'waiting';
        const row = appendText(items, 'li', `Session ${session.identity}: ${state}`);
        if (state !== 'ended') {
          const end = document.createElement('button');
          end.type = 'button';
          end.textContent = 'End';
          end.addEventListener('click', () => { end.disabled = true; endSession(session.identity); });
          row.append(' ', end);
        }
      }
      section.append(items);
      return section;
    });
    list.replaceChildren(...rows);
    // Add a device.
    id('m12-add-review').hidden = !addReview?.label || Boolean(addReview.done);
    id('m12-add-lines').replaceChildren();
    if (addReview?.label) {
      appendText(id('m12-add-lines'), 'li', `Device: ${addReview.label}`);
      for (const server of addReview.servers ?? []) appendText(id('m12-add-lines'), 'li', `${server.machine}: add key ${server.fingerprint}`);
    }
    id('m12-add-approve').disabled = devicesBusy() || !navigator.onLine;
    const done = addReview?.done;
    id('m12-add-relay').hidden = !done?.relay;
    id('m12-add-relay-block').textContent = done?.relay ?? '';
    id('m12-add-relay-check').textContent = done?.relay_check ?? '';
    // Request access from an existing device.
    const servers = id('m12-request-servers');
    servers.replaceChildren();
    if (requestList?.error) appendText(servers, 'li', requestList.error);
    for (const server of requestList?.servers ?? []) {
      appendText(servers, 'li', `${server.machine} · ${server.user}@${server.host}:${server.port} · ${server.pin}${server.saved ? ' · already saved' : ''}`);
    }
    id('m12-request-save').hidden = !requestList?.servers || requestList.adopted;
    id('m12-request-name').hidden = id('m12-request-make').hidden = !requestList?.adopted;
    id('m12-request-result').hidden = !requestList?.code;
    id('m12-request-code').value = requestList?.code ?? '';
  }
  id('m12-devices-check').addEventListener('click', () => {
    if (!ready || devicesBusy()) return;
    for (const server of targets()) if (devicesListed(server.machine)) askDevices({kind: 'keys', machine: server.machine}, server.machine);
    render();
  });
  id('m12-add-check').addEventListener('click', () => {
    addReview = undefined;
    askDevices({kind: 'inspect', code: id('m12-add-code').value});
    render();
  });
  id('m12-add-approve').addEventListener('click', () => {
    if (!addReview?.code || devicesBusy()) return;
    askDevices({kind: 'authorize', code: addReview.code});
    render();
  });
  id('m12-request-preview').addEventListener('click', () => {
    requestList = undefined;
    askDevices({kind: 'preview', list: id('m12-request-list').value});
    render();
  });
  id('m12-request-save').addEventListener('click', () => {
    if (!requestList?.list || devicesBusy()) return;
    askDevices({kind: 'adopt', list: requestList.list});
    render();
  });
  id('m12-request-make').addEventListener('click', () => {
    askDevices({kind: 'request', label: id('m12-request-label').value.trim()});
    render();
  });
  id('m12-request-copy').addEventListener('click', () => copy(id('m12-request-code').value, id('m12-devices-status'), 'Copy failed. Select the code and copy it.'));

  // Restore points. Every step that changes a server is shown first on an approval card, runs
  // as a fixed step with no AI request, and its result comes back from the vault's own record.
  const provenIds = name => Object.keys(known(name).tools).filter(id => !cannotRun(name, id));
  // A tool the standard setup found this server cannot run: no picker chooses it by itself again.
  const cannotRun = (name, id) => known(name).tools[id] === 'unsupported';
  const pointsAsked = (name, kind) => [...pointRequests.values()].some(item => item.machine === name && (!kind || item.kind === kind));
  const pointsBusy = name => [...pointRequests.values()].some(item => item.machine === name && item.kind !== 'view');
  // A server takes one fixed session at a time: a step waits for a health or log read that is
  // on its way, and health reads wait for a step.
  const sessionAsk = kind => !['view', 'preview'].includes(kind);
  function stepOpen(name) {
    return [...pointRequests.values()].some(item => item.machine === name && sessionAsk(item.kind)) || deviceStep(name);
  }
  function pumpPoints() {
    for (const [request, item] of pointRequests) {
      if (!item.held || reading(item.machine) ||
          [...pointRequests.values()].some(other => other.machine === item.machine && sessionAsk(other.kind) && !other.held)) continue;
      pointRequests.set(request, {machine: item.machine, kind: item.kind, sent: Date.now()});
      post?.({restore_points: {machine: item.machine, request, ask: item.held}});
    }
  }
  function askPoints(name, ask, kind = ask.kind) {
    const request = crypto.randomUUID();
    pointRequests.set(request, {machine: name, kind, sent: Date.now(), ...(sessionAsk(kind) && {held: ask})});
    if (sessionAsk(kind)) pumpPoints();
    else post?.({restore_points: {machine: name, request, ask}});
    return request;
  }
  function closeApproval() {
    approval = undefined;
    if (approveDialog.open) approveDialog.close();
  }
  function beginWork(action, restorePoint) {
    setGoal(action);
    if (restorePoint) draft = {...draft, restorePoint};
    prepareWork();
  }
  // A guided run's draft. Its picks are this server's guided selection, seeded from `tools` when
  // given; its restore point is saved on the work screen before Start appears.
  function guidedDraft(name, action, tools, extra = '') {
    const selection = getGuided(name);
    if (tools) selection.ids = guidedBundleSelection(tools).map(item => item.id);
    selection.notice = '';
    return {action, machine: name, tools: guidedBundleSelection(selection.ids), extra, guided: true, consent: false};
  }
  function beginGuidedBundle(action) {
    if (!ready || !target(machine) || work(machine).session) return;
    startAttempt = undefined;
    draft = guidedDraft(machine, action);
    prepareWork();
  }
  function guidedPending(name = machine) {
    return Boolean(draft?.guided && draft.machine === name && !draft.restorePoint && !work(name).session);
  }
  // The mandatory snapshot covers what the server is proven to run and what this run changes.
  function saveGuidedPoint() {
    if (!guidedPending() || !draft.consent) return;
    const restoreIds = [...new Set([...provenIds(machine), ...draft.tools.map(tool => tool.id)])];
    if (openApproval({kind: 'snapshot', restoreIds, mandatoryRestore: true, consent: true, guided: true})) return;
    getGuided(machine).notice = 'Wait for the current restore point check, then try again.';
    render();
  }
  function beginProtectedWork(action) {
    if (!provenIds(machine).length) return beginWork(action);
    // A manual change saves only what this server is proven to run.
    if (openApproval({kind: 'snapshot', then: action})) return;
    pointResults.set(machine, ['', 'warn', 'Wait for the current restore point check, then try again.']);
    render();
  }
  function workerChanged() {
    if (trial?.status === 'testing') clearTrial();
    const affected = new Set([...pointRequests.values()].map(item => item.machine));
    pointRequests.clear();
    forgetDeviceRequests();
    healthRequests.clear();
    t3link.workerChanged();
    keyFor = undefined;
    // The new worker's reports say how far a setup being finished came; the person goes on from there.
    finishing = undefined;
    if (draft?.finish) draft.finish = false;
    if (log?.pending) log = {...log, pending: false, waiting: false, error: 'The log could not be read. Try again.'};
    // A result that is still unread stays.
    if (approval && approval.state !== 'failed') failApproval('The app reopened. It checks the server for the last step before you can try again.');
    for (const name of affected) points.delete(name);
  }
  function openApproval(next) {
    if (!ready || !readable(machine) || pointsBusy(machine) || points.get(machine)?.unsettled || points.get(machine)?.relist) return false;
    const snapshotIds = next.restoreIds?.length ? next.restoreIds : provenIds(machine);
    const want = next.kind === 'snapshot' ? {kind: 'snapshot', tools: restoreTools(snapshotIds)}
      : next.kind === 'restore' ? {kind: 'restore', name: next.name, tools: restoreTools(tools.map(tool => tool.id))} : {kind: 'prune'};
    approval = {...next, machine, state: 'preview'};
    approval.request = askPoints(machine, {kind: 'preview', want}, 'preview');
    if (!approveDialog.open) approveDialog.showModal();
    render();
    return true;
  }
  const failApproval = text => { approval = {...approval, state: 'failed', error: text}; };
  function pointsResult(name, rollback) {
    const own = pointResults.get(name);
    if (!rollback) return own ?? [];
    return [rollback.label, rollback.tone, [rollback.text, rollback.state !== 'pending' && own?.[2]].filter(Boolean).join(' '), own?.[3]];
  }
  const noRollbackAnswer = 'No answer came back. If the rollback started, its cards follow it. Otherwise nothing was changed.';
  // The cards show a rollback as the vault recorded it. An attempt that ended without one is told in
  // its approval dialog, which stays until it is closed.
  function settleRollback(name, data, point, running) {
    const said = typeof data.error === 'string' && data.error.length < 240 ? data.error : undefined;
    const tell = text => {
      if (running) failApproval(text);
      else untold.set(name, {kind: 'restore', name: point, machine: name, state: 'failed', error: text});
    };
    if (data.settled === 'done' && data.outcome) {
      if (data.outcome.kind === 'restored') {
        const result = journaledRollback(data.outcome);
        if (running && result.state === 'incomplete') tell(result.text);
        else if (running) closeApproval();
        return;
      }
      const [,, text, offer] = stepResult(data.outcome);
      if (offer) pointResults.set(name, ['', '', '', true]);
      return tell(text);
    }
    // While the vault holds the rollback open, its card says why the last check failed.
    if (points.get(name)?.unsettled_rollback) {
      if (said) pointResults.set(name, ['', 'warn', said]);
      if (running) closeApproval();
    } else if (data.settled === 'not_run') tell(said ?? 'The rollback did not run, so nothing was changed. Try again.');
    else if (data.settled === 'unknown') tell('The rollback’s result is unknown. The server’s restore points are being read again.');
    else if (running) tell(said ? `${said} If the rollback started, its cards follow it.` : noRollbackAnswer);
  }
  function settlePoints(name, data, running) {
    if (data.settled === 'done' && data.outcome) {
      const kind = data.outcome.kind;
      const result = stepResult(data.outcome);
      if (kind !== 'restored' && kind !== 'listed') pointResults.set(name, result);
      if (!running) return;
      if (running.kind === 'snapshot' && kind === 'saved' && data.outcome.verified) {
        // Guided work goes on only with the very point that was approved.
        if (running.guided && (!running.step?.name || data.outcome.name !== running.step.name)) {
          return failApproval('The server answered for a different restore point than the one you approved, so setup did not go on. Save the restore point again.');
        }
        const point = (points.get(name)?.points ?? []).find(item => item?.verified && item.name === data.outcome.name)
          ?? (data.view ? undefined : {name: data.outcome.name, tools: running.restoreIds ?? provenIds(name), verified: true});
        if (!point) return failApproval('The saved restore point is not on the server’s list, so setup did not go on. Save it again.');
        closeApproval();
        if (running.guided) {
          if (draft?.guided && draft.machine === name) draft = {...draft, restorePoint: point};
          getGuided(name).notice = '';
          // Start's goal is built with the page: it is rebuilt to name the bound point.
          refresh();
        } else if (running.then && machine === name && readable(name)) beginWork(running.then, point);
        return;
      }
      if (kind !== 'pruned') return failApproval(result[2]);
      closeApproval();
      return;
    }
    const said = typeof data.error === 'string' && data.error.length < 240 ? data.error : undefined;
    const text = data.settled === 'not_run' ? said ?? 'The step did not run, so nothing was changed. Try again.'
      : data.settled === 'running' ? 'The step is still running on the server. This page checks again in a moment.'
      : data.settled === 'unknown' ? 'The step’s result is unknown. The server’s restore points are being read again.'
      : said ?? 'No answer yet. This page checks again in a moment.';
    if (running) failApproval(text);
    pointResults.set(name, ['', 'warn', text]);
  }
  function receivePoints(data) {
    const asked = pointRequests.get(data.request);
    if (!asked || !ready) return;
    const name = asked.machine;
    const wayBack = () => { const {session, task} = work(name); return Boolean(task) && canRollBack(task, session); };
    const offered = wayBack();
    pointRequests.delete(data.request);
    const before = points.get(name);
    const view = Number.isSafeInteger(data.view?.position) || (data.view?.rollback === null && !before && report.journal_position == null && !known(name).warning)
      ? data.view : undefined;
    const open = before?.unsettled_rollback;
    // A late reply still finishes its own step, but cannot replace a later journal view.
    const late = view && view.position < before?.position;
    if (view && !late) {
      // Health read since the last result this phone recorded still counts after a reload.
      if ((view.rollback_at ?? 0) !== ((before ?? known(name)).rollback_at ?? 0)) {
        pointResults.delete(name);
        resetHealth(name);
      }
      // The reason of an open rollback goes with it, also when another one is open by now.
      if (before?.unsettled_rollback && view.unsettled_rollback !== before.unsettled_rollback && pointResults.get(name)?.[0] === '') pointResults.delete(name);
      points.set(name, view);
      if (stale(name)) viewMissing.add(name);
      else viewMissing.delete(name);
      // Setup cannot go on with a point that this server no longer lists. A long list leaves out the oldest.
      if (draft?.guided && draft.machine === name && draft.restorePoint && view.known !== false &&
          !((view.points ?? []).find(item => item?.name === draft.restorePoint.name)?.verified ?? Boolean(view.more))) {
        draft = {...draft, restorePoint: undefined};
        getGuided(name).notice = 'The saved restore point is no longer on the server. Save it again.';
      }
      remember();
    } else if (!late && asked.kind !== 'preview') viewMissing.add(name);
    if (asked.kind === 'preview') {
      if (approval?.request === data.request) {
        approval = Array.isArray(data.approval) && data.step
          ? {...approval, state: 'ready', step: data.step, lines: data.approval.filter(line => typeof line === 'string')}
          : {...approval, state: 'failed', error: typeof data.error === 'string' && data.error.length < 240 ? data.error : 'This step could not be prepared.'};
      }
    } else if (asked.kind !== 'view' && !(late && asked.kind === 'recover')) {
      const running = approval?.state === 'running' && (approval.run === data.request ||
        (approval.slow && asked.kind === 'recover' && name === approval.machine)) ? approval : undefined;
      // A step that keeps failing is asked about less and less often, up to four minutes apart.
      settleEvery = data.settled === 'done' ? 15000 : Math.min(settleEvery * 2, 240000);
      if (pointResults.get(name)?.[0] === '') pointResults.delete(name);
      const point = running ? running.kind === 'restore' && running.name : asked.kind === 'recover' && open;
      // The server is still copying, or did not say: the window stays and follows this save until it ends.
      // With another host key it cannot be followed: that ends it, with the reason, and is asked about seldom.
      if (data.host_key) settleEvery = 240000;
      if (running?.kind === 'snapshot' && ['running', 'waiting'].includes(data.settled) && !data.host_key) {
        approval = {...approval, slow: running.slow === 'running' ? running.slow : data.settled,
          why: data.settled === 'waiting' && typeof data.error === 'string' && data.error.length < 240 ? data.error : undefined};
        settleEvery = 15000;
      } else if (point) settleRollback(name, data, point, running);
      else settlePoints(name, data, running);
    }
    pumpPoints();
    // A setup being finished goes on from this answer, with its Start built anew. The card of a stopped
    // one offers its restore point as soon as the server lists it, and no longer than that.
    if (finishing || wayBack() !== offered) refresh();
    else render();
  }
  // A step whose result never arrived is read back, and an unknown result is followed by a
  // listing, without a tap: neither changes the server. After a reply without a view, the vault's own
  // view is asked for first: it says whether a step is still open, and settles a pending rollback.
  function tickPoints() {
    const now = Date.now();
    const expired = new Set();
    for (const [request, item] of pointRequests) {
      if (Math.abs(now - item.sent) <= (['view', 'preview'].includes(item.kind) ? 30000 : 400000)) continue;
      pointRequests.delete(request);
      if ((approval?.state === 'preview' && approval.request === request) || (approval?.state === 'running' && approval.run === request)) {
        failApproval(approval.run === request && approval.kind === 'restore' ? noRollbackAnswer : 'No answer yet. The step is checked again when this server is read.');
      }
      if (item.kind === 'view') {
        viewMissing.add(item.machine);
        expired.add(item.machine);
      } else if (ready && target(item.machine)) askPoints(item.machine, {kind: 'view'});
    }
    // Reading the vault uses no server connection, even while work is open.
    const late = statusNames(view).filter(name => viewMissing.has(name));
    if (late.length && Math.abs(now - lastReread) >= 15000) {
      lastReread = now;
      for (const name of late) if (!expired.has(name) && !pointsAsked(name)) askPoints(name, {kind: 'view'});
    }
    const saved = points.get(machine);
    // A step left open is read back from every screen that can start one.
    if (!['machine-detail', 'installing', 'ready'].includes(view) || !readable(machine) || pointsBusy(machine)) return;
    if (!(saved?.unsettled || saved?.relist) || viewMissing.has(machine) || Math.abs(now - lastSettle) < settleEvery) return;
    lastSettle = now;
    askPoints(machine, {kind: saved.unsettled ? 'recover' : 'list'});
  }
  id('m11-points-save').addEventListener('click', () => openApproval({kind: 'snapshot'}));
  id('m11-points-prune').addEventListener('click', () => openApproval({kind: 'prune'}));
  id('m11-points-undo').addEventListener('click', () => {
    const last = points.get(machine)?.rollback;
    if (last) openApproval({kind: 'restore', name: last.safety, undo: true});
  });
  id('m11-points-finish').addEventListener('click', () => {
    const state = points.get(machine)?.interrupted;
    if (state) openApproval({kind: 'restore', name: state.point});
  });
  id('m11-points-refresh').addEventListener('click', () => {
    if (!ready || !readable(machine) || pointsBusy(machine) || points.get(machine)?.unsettled) return;
    askPoints(machine, {kind: 'list'});
    render();
  });
  id('m11-approve-yes').addEventListener('click', () => {
    if (approval?.state !== 'ready' || !readable(approval.machine) || (approval.mandatoryRestore && !approval.consent)) return;
    if (approval.kind === 'restore' && !navigator.onLine) return;
    if (!navigator.onLine) {
      // Held in the vault and sent once on return; the server's list is read again then.
      post?.({held: {ask: {kind: 'hold', tap: {kind: 'step', machine: approval.machine, step: approval.step}}}});
      pointResults.set(approval.machine, ['', 'warn', 'Held — sends when you are back online.']);
      closeApproval();
      render();
      return;
    }
    approval = {...approval, state: 'running', run: askPoints(approval.machine, {kind: 'run', step: approval.step}, 'run')};
    if (approval.kind === 'restore') pointResults.delete(approval.machine);
    render();
  });
  id('m11-approve-skip').addEventListener('click', () => {
    if (!approval || approval.state === 'running' || approval.mandatoryRestore) return;
    const {then, machine: name} = approval;
    closeApproval();
    if (then && ready && machine === name && readable(name)) beginWork(then);
    else render();
  });
  id('m11-approve-no').addEventListener('click', () => {
    if (approval?.state === 'running' && approval.kind !== 'snapshot') return;
    closeApproval();
    render();
  });
  approveDialog.addEventListener('cancel', event => {
    if (approval?.state === 'running' && approval.kind !== 'snapshot') event.preventDefault();
    else approval = undefined;
  });

  // No server reads Healthy before the vault's view of its restore points is here: that view alone
  // rules out an incomplete rollback this phone has no record of.
  function serverStatus(name) {
    // What the provider says of a rented server goes before an earlier reading of its health.
    const rentedNow = rental?.label(name);
    if (rentedNow) return rentedNow;
    const health = healthView(name);
    const status = healthStatus(savedStatus(name), health);
    if (points.get(name)?.rollback_at && health.kind === 'none' && status[1] === 'ok') return ['Health not checked', 'rec'];
    if (status[1] !== 'ok' || freshPoints(name)) return status;
    return pointsAsked(name, 'view')
      ? ['Checking…', 'rec'] : ['Could not read status', 'warn'];
  }
  // The servers whose status the screen shows: the lists on the first screens, and the switcher on a server's page.
  function statusNames(screen) {
    const listed = ['home', 'ai-chat', 'machine-detail'].includes(screen) && !waiting() ? targets().map(server => server.machine).filter(name => !removed(name) && !rental?.label(name)) : [];
    return ['machine-detail', 'installing', 'ready'].includes(screen) && target(machine) ? [machine, ...listed.filter(name => name !== machine)] : listed;
  }

  function savedStatus(name) {
    const {session, task} = work(name);
    const verdict = task?.verdict ?? (!session ? target(name)?.latest_work?.verdict : undefined);
    if (purchaseOpen() && (purchase().machine === name || !name) || rental?.open() === name) return ['Purchase in progress', 'warn'];
    if (session && awaitsDecision(task, session)) return ['Needs your decision', 'warn'];
    const unfinished = !verdict && unfinishedSetup(name) ? ['Setup not finished', 'warn'] : undefined;
    if (session && unfinished) return unfinished;
    if (session && task?.status === 'paused' && !verdict) return ['Paused', 'warn'];
    if (session && !verdict) return ['Working', 'rec'];
    const rollback = rollbackNow(name);
    if (rollback) return rollback.state === 'verified' ? [rollback.label, rollback.tone] : ['Needs attention', 'warn'];
    const finished = task?.verdict ? task : target(name)?.latest_work;
    const check = taskVerification(finished, checksPassed);
    if (states(name).some(tool => tool.how === 'failed') || check.failedChecks.length || check.kind === 'unconfirmed') {
      return ['Needs attention', 'warn'];
    }
    // Without check results in the report, the saved record of that run decides.
    if (check.kind === 'unavailable' && !evidenceHolds(name, finished === task ? task : undefined)) return ['Needs attention', 'warn'];
    if (verdict?.startsWith('Delivered (') && !snapshotFinding(task)) return ['Healthy', 'ok'];
    if (verdict) return ['Needs attention', 'warn'];
    if (target(name)?.host_key_hold) return ['Host keys not confirmed', 'warn'];
    if (target(name)?.restored) return ['Restored · not yet checked', 'warn'];
    return unfinished ?? ['Setup pending', 'warn'];
  }

  function route(server) {
    // The route was recorded on the phone that paired the server; for a restored one, the relay says it.
    return rented(server.machine) ? 'direct' : known(server.machine).route
      ?? (!server.relay ? 'direct' : server.restored ? (server.relay === defaultRelay?.() ? 'direct' : 'relay') : undefined);
  }

  function reach(server) {
    const kind = route(server);
    // A rented server has no relay program of its own, and is reached through the relay of its order.
    if ((kind === 'relay' || rented(server.machine)) && validRelayUrl(server.relay)) return `Via relay ${new URL(server.relay).host}`;
    return kind === 'direct' ? 'Direct SSH' : 'SSH route unrecorded';
  }

  // The verified tools and the default assistant, in one line.
  function toolSummary(name) {
    const found = states(name);
    const count = found.filter(tool => tool.how === 'service' || tool.how === 'cli').length;
    const hermes = found.find(tool => tool.id === 'hermes')?.how;
    return [count ? `${count} AI tool${count === 1 ? '' : 's'} verified` : 'No AI tools verified yet',
      hermes === 'failed' ? 'Hermes needs attention' : hermes && hermes !== 'unsupported' ? 'Hermes is the default assistant' : count && 'no default assistant',
      ...found.filter(tool => tool.how === 'unsupported').map(tool => `${tool.name} not supported on this server`),
    ].filter(Boolean).join(' · ');
  }

  // A server's open work session, by what it is for.
  function workNote(name) {
    const {session, task} = work(name);
    if (!session) return;
    const state = task?.verdict ? 'finished, ready to end' : awaitsDecision(task, session) ? 'waiting for your decision' : task?.status === 'paused' ? 'paused' : 'open';
    return `Work session ${state} · ${actions[goalAction(session.goal?.text)] ?? 'Setup'}`;
  }

  const openRow = name => {
    if (name || rental?.open() === name) showServer(name);
    else { path = 'rent'; go('rent-pay'); }
  };

  // One line per server above the chat, with its state in words; a press opens the server.
  function renderChatServers(rows) {
    const slot = id('m4-chat-servers');
    const lines = rows.map(([name, [text, tone]]) => [name, text, tone,
      ...states(name).filter(tool => tool.how === 'unsupported').map(tool => `${tool.name} not supported on this server`)]);
    slot.hidden = !lines.length;
    const shown = JSON.stringify(lines);
    if (slot.dataset.shown === shown) return;
    slot.dataset.shown = shown;
    const focused = slot.contains(document.activeElement) ? document.activeElement.dataset.chatServer : null;
    slot.replaceChildren();
    for (const [name, text, tone, ...notes] of lines) {
      const button = appendText(slot, 'button', '');
      button.type = 'button';
      button.className = 'server-line';
      button.dataset.chatServer = name;
      appendText(button, 'strong', name || 'Continue server purchase');
      pill(appendText(button, 'span', ''), text, tone);
      for (const note of notes) appendText(button, 'small', note);
      button.addEventListener('click', () => openRow(name));
      if (focused === name) button.focus({preventScroll: true});
    }
  }

  function renderServers() {
    const names = new Set([
      ...(report.setup ?? []).map(row => row.entry?.machine).filter(name => !rental?.withoutServer(name)),
      ...targets().map(row => row.machine),
      ...(purchaseOpen() ? [purchase().machine ?? ''] : []),
      rental?.open(),
    ].filter(name => name !== undefined));
    const rows = [...names].filter(name => !removed(name)).map(name => {
      const server = target(name);
      const health = server && !rental?.label(name) ? healthView(name) : {kind: 'none'};
      return [name, serverStatus(name), ...(server ? [`${server.host} · ${reach(server)}`, toolSummary(name), workNote(name),
        health.kind === 'none' ? undefined : health, checking(name)] : [])];
    });
    // Most urgent first; servers in the same state keep their order.
    rows.sort((a, b) => severity(a[1][0]) - severity(b[1][0]));
    if (view === 'ai-chat') renderChatServers(rows);
    const hidden = [...names].filter(removed);
    const signature = JSON.stringify([rows, hidden]);
    if (listSignature !== signature) {
      listSignature = signature;
      const slot = id('m2-home-machines');
      const focused = slot.contains(document.activeElement) ? document.activeElement.dataset.machineName : null;
      slot.replaceChildren();
      for (const [name, [text, tone], address, summary, note, health, busy] of rows) {
        const button = appendText(slot, 'button', '');
        button.type = 'button';
        button.className = 'action-card';
        button.dataset.machineName = name;
        const line = appendText(button, 'strong', name || 'Continue server purchase');
        pill(appendText(line, 'span', ''), text, tone);
        if (address) appendText(button, 'span', address).dataset.serverReach = '';
        if (summary) appendText(button, 'span', summary).dataset.serverTools = '';
        if (note) appendText(button, 'span', note).dataset.serverWork = '';
        if (health) renderMeters(button, health, 'small');
        button.toggleAttribute('data-checking', Boolean(busy));
        button.addEventListener('click', () => openRow(name));
        if (focused === name) button.focus({preventScroll: true});
      }
      const list = id('m8-removed-list');
      list.replaceChildren();
      for (const name of hidden) {
        const restore = appendText(appendText(list, 'li', name), 'button', 'Restore');
        restore.type = 'button';
        restore.dataset.restoreServer = name;
        restore.setAttribute('aria-label', `Restore ${name}`);
        restore.addEventListener('click', () => {
          fleet.removed.delete(name);
          const saved = writeFleet();
          notice = `${name} is back in your list.` + (saved ? '' : ' This change lasts until you lock or reload.');
          refresh();
        });
      }
      id('m8-removed').hidden = !hidden.length;
    }
    id('m8-home-notice').textContent = notice;
    const open = targets().map(server => server.machine).filter(readable);
    id('m11-check-all').hidden = !open.length;
    id('m11-check-all').disabled = open.every(checking);
    id('m11-check-all').textContent = open.length && open.every(checking) ? 'Checking…' : 'Check now';
    id('m4-empty-hero').hidden = Boolean(rows.length);
    // A restored vault allocates no new server identity until its seed is replaced (`STA-22b`).
    const restored = Boolean(ready && report.restored);
    id('m4-server-choices').hidden = restored || (view === 'home' && Boolean(rows.length));
    id('m4-add').hidden = restored;
    id('m10-restored-note').hidden = !restored;
    id('m2-home-machines-card').hidden = !rows.length;
    // The list a restore came from already names its servers.
    const pass = passStamp(report);
    // An export saved before the pass was kept predates any cutover: it carries the current pass.
    if (ready && !restored && fleet.exported && fleet.exportedPass === undefined) {
      fleet.exportedPass = pass;
      writeFleet();
    }
    const reminder = restored || !ready ? ''
      : exportReminder({exported: fleet.exported, exportedPass: fleet.exportedPass, names: targets().map(server => server.machine), pass});
    id('m10-export-prompt').hidden = !reminder;
    id('m10-export-prompt').firstElementChild.textContent = reminder;
  }

  function renderDashboard() {
    const server = target(machine);
    const {session, task} = work(machine);
    const outcome = task ?? server?.latest_work;
    const [status, tone] = serverStatus(machine);
    id('m2-machine-name').textContent = machine ?? '';
    id('m2-machine-summary').textContent = server ? `${server.host} · ${server.user} · ${reach(server)}` : '';
    id('m2-machine-live').textContent = status;
    id('m2-machine-live').dataset.tone = tone;
    const latest = id('m2-machine-latest');
    latest.textContent = snapshotFinding(outcome) ?? (outcome?.verdict ? `Latest check · ${outcome.verdict}` : '');
    latest.hidden = !latest.textContent;
    id('m4-server-connection').textContent = server ? `Host: ${server.host}:${server.port}\nTrusted Ed25519 fingerprint: ${server.pin}` : '';
    const initial = needsInitialGoal();
    const resume = id('m2-continue');
    const left = unfinishedSetup();
    resume.hidden = !session && !outcome && !initial;
    resume.textContent = initial ? 'Install the Standard AI Bundle' : left ? 'Finish with the standard setup' : session ? 'Open work session' : 'See last result';
    id('m2-open-work').hidden = !(left && session);
    id('m4-dashboard-logs').closest('details').hidden = !server && !outcome;
    id('m2-active-work').textContent = left ? 'The standard setup can finish this server without AI credit. What already works stays.' : session ? 'End the open session before starting a different goal.' : '';
    const endSlot = id('m10-end-session');
    if (endSlot.firstElementChild?.dataset.session !== session?.identity) {
      endSlot.replaceChildren();
      if (session) {
        const end = appendText(endSlot, 'button', 'End session');
        end.type = 'button';
        end.dataset.session = session.identity;
        end.addEventListener('click', () => {
          end.disabled = true;
          endSession(session.identity);
        });
      }
    }
    if (report.error && endSlot.firstElementChild) endSlot.firstElementChild.disabled = false;
    const repair = document.querySelector('[data-maintenance="repair"]');
    const health = document.querySelector('[data-maintenance="health"]');
    // A finished task with findings, or a service the health card sees stopped.
    const needsRepair = (tone === 'warn' && Boolean(outcome?.verdict)) || Boolean(server && healthView(machine).rows?.some(row => !row.active));
    repair.textContent = needsRepair ? 'Diagnose & fix problem' : 'Fix a problem';
    // A new server's page offers Fix a problem beside the install; its health card is the check.
    const maintenance = Boolean(server && !session);
    for (const button of document.querySelectorAll('[data-maintenance]')) {
      button.hidden = !maintenance || (button === health && needsRepair) || (initial && button !== repair);
      button.disabled = !maintenance;
    }
    renderRollbackSlot(rollbackCard, server, session, outcome);
    renderGuidedBundle(server, session, initial);
    renderHealth(server, session);
    renderPoints(server, session, initial);
    renderAccess(server, session, initial);
    id('m8-backups').hidden = !server || initial;
    const backup = /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)/.exec(known(machine).backup ?? '');
    id('m8-backup-latest').textContent = backup
      ? `Last backup: ${backup[1]}-${backup[2]}-${backup[3]} ${backup[4]}:${backup[5]} UTC.`
      : 'No backup taken from this phone yet.';
    id('m8-remove').hidden = !server;
    const slot = id('m2-machine-tools');
    slot.replaceChildren();
    for (const tool of states(machine)) {
      const [text, tone, verified] = ({
        service: ['Running · verified', 'ok', 'service'], cli: ['Installed · verified', 'ok', 'cli'], failed: ['Check failed', 'warn', ''],
        unsupported: ['Not supported on this server', '', ''],
      })[tool.how] ?? ['Not yet verified', '', ''];
      const row = appendText(slot, 'li', tool.name);
      row.dataset.tool = tool.id;
      row.dataset.verified = verified;
      pill(appendText(row, 'span', ''), text, tone);
    }
    renderToolNotes('m2-tool-notes', server, states(machine).filter(tool => ['service', 'cli'].includes(tool.how)));
    const next = renderConnect('machine-detail', server, session, task);
    // A server that is switched off or gone offers its rental's one step, and no work.
    if (rental?.label(machine)) return undefined;
    if (initial || left || (session && !finished(task))) return resume;
    if (needsRepair && maintenance) return repair;
    return next ?? (session ? resume : maintenance ? health : undefined);
  }

  // For each tool that works: what it is, what it still needs, and how to start using it.
  function renderToolNotes(name, server, found) {
    const slot = id(name);
    if (!server || !found.length) return clearSlot(slot);
    slot.hidden = false;
    const listed = recipes.filter(item => found.some(({id}) => id === item.id));
    const t3 = listed.find(tool => tool.id === 't3code');
    // Drawn again only for other tools, so that the open fold stays open.
    const shown = JSON.stringify([machine, server.user, listed.map(tool => tool.id), rented(machine)]);
    if (slot.dataset.shown === shown) return;
    slot.dataset.shown = shown;
    slot.replaceChildren();
    appendText(slot, 'h3', 'How to start using them');
    if (t3) appendText(slot, 'p', 'You talk to them in T3 Code. Connect it to this server once, sign in to the T3 app or app.t3.codes with the same T3 account, then start a thread and choose an agent.');
    for (const tool of t3 ? [t3, ...listed.filter(tool => tool !== t3)] : listed) {
      const note = appendText(slot, 'p', '');
      note.dataset.toolNote = tool.id;
      appendText(note, 'strong', tool.name);
      note.append(`: ${tool.use}${t3 && tool.inT3 ? ` ${tool.inT3}` : ''}`);
    }
    const typed = listed.filter(tool => tool.start);
    if (!typed.length) return;
    const fold = appendText(slot, 'details', '');
    appendText(fold, 'summary', 'If you have a terminal on this server');
    for (const {name: title, start: [command, purpose, open]} of typed) {
      const how = appendText(fold, 'p', `${title}: type `);
      appendText(how, 'code', command);
      how.append(` ${purpose}, then `);
      appendText(how, 'code', open);
      how.append(' to open it.');
    }
    appendText(fold, 'p', `The commands are typed in a terminal on this server${server.user ? `, signed in as ${server.user}` : ''}. Farseed has no terminal of its own, and it never asks for these sign-ins or keys.${
      rented(machine) ? ' This server lets in only the devices you added to Farseed; there is no button yet that lets another computer in.' : ''}`).className = 'hint';
  }

  // Show the default tool first.
  function renderPicks(parent, ids, onChange) {
    const picks = appendText(parent, 'div', '');
    picks.className = 'guided-picks';
    picks.setAttribute('role', 'group');
    picks.setAttribute('aria-label', 'Standard AI Bundle tools');
    for (const option of guidedBundleOptions(ids)) {
      const button = appendText(picks, 'button', '');
      button.type = 'button';
      button.className = 'guided-pick';
      button.dataset.guidedTool = option.id;
      button.setAttribute('aria-pressed', String(option.selected));
      const top = appendText(button, 'strong', '');
      appendText(top, 'span', option.name);
      const badge = option.defaultSelected && option.selected ? 'Default' : option.selected ? 'Selected' : 'Optional';
      pill(appendText(top, 'span', ''), badge, option.selected ? 'ok' : '');
      appendText(button, 'span', cannotRun(machine, option.id) ? 'not supported on this server' : option.role).className = 'guided-role';
      button.addEventListener('click', () => {
        const current = getGuided(machine);
        const set = new Set(ids);
        if (set.has(option.id)) {
          if (set.size <= 1) {
            current.notice = 'Keep at least one tool selected.';
            render();
            return;
          }
          set.delete(option.id);
        } else set.add(option.id);
        current.ids = guidedBundleSelection([...set]).map(item => item.id);
        current.notice = '';
        onChange?.(current.ids);
        render();
      });
    }
  }
  function renderGuidedSummary(parent, summary) {
    const box = appendText(parent, 'div', '');
    box.className = 'guided-summary';
    appendText(box, 'p', summary.installSummary).dataset.guidedInstall = '';
    appendText(box, 'p', summary.restorePointSummary).dataset.guidedRestore = '';
    appendText(box, 'p', summary.snapshotDisclosure).dataset.guidedDisclosure = '';
    appendText(box, 'p', summary.approvalSummary).dataset.guidedApproval = '';
    if (summary.connectionSummary) appendText(box, 'p', summary.connectionSummary).dataset.guidedConnection = '';
    const steps = appendText(box, 'ol', '');
    steps.className = 'guided-steps';
    for (const line of summary.steps) appendText(steps, 'li', line);
    return box;
  }
  function renderGuidedNotice(parent, text) {
    if (!text) return;
    const note = appendText(parent, 'p', text);
    note.className = 'step-error';
    note.dataset.guidedNotice = '';
    note.setAttribute('role', 'status');
  }

  // The server page's guided card. A new server installs with Install the Standard AI Bundle; a
  // set-up server starts a guided upgrade here. Both save their restore point on the work screen.
  function renderGuidedBundle(server, session, initial) {
    const visibleCard = Boolean(server && !session && !server.restored);
    guidedCard.hidden = !visibleCard;
    if (!visibleCard) return;
    const selection = getGuided(machine);
    // A picked tool that was never proven here is set up by the fixed steps, which leave a working
    // tool as it is; an upgrade needs every pick to be there.
    const mode = initial || selection.ids.some(tool => !provenIds(machine).includes(tool)) ? 'bundle' : 'manage';
    const summary = guidedBundleSummary(selection.ids, {action: mode, proven: provenIds(machine), standard: mode === 'bundle'});
    const shown = JSON.stringify([machine, mode, selection.ids, selection.notice, summary.restorePointSummary, summary.snapshotDisclosure, readable(machine)]);
    if (guidedCard.dataset.shown === shown) return;
    guidedCard.dataset.shown = shown;
    guidedCard.replaceChildren();

    const header = appendText(guidedCard, 'div', '');
    header.className = 'guided-header';
    appendText(header, 'h2', 'Guided Standard AI Bundle');
    pill(appendText(header, 'span', ''), initial ? 'New server' : 'Add or upgrade', initial ? 'ok' : 'rec');
    appendText(guidedCard, 'p', initial
      ? 'Hermes and T3 Code are selected by default. Tap a tool to include it or leave it out, then tap Install the Standard AI Bundle.'
      : 'Hermes and T3 Code are selected by default. Tap a tool to include it or leave it out.').className = 'hint';
    renderPicks(guidedCard, selection.ids);
    renderGuidedSummary(guidedCard, summary).id = 'guided-summary';
    renderGuidedNotice(guidedCard, selection.notice);
    if (initial) return;
    const startButton = appendText(guidedCard, 'button', mode === 'bundle' ? 'Start the standard setup' : 'Start guided upgrade');
    startButton.id = 'guided-start';
    startButton.type = 'button';
    startButton.className = 'choice guided-start';
    startButton.disabled = !readable(machine);
    startButton.addEventListener('click', () => beginGuidedBundle(mode));
  }

  // The work screen of a guided draft before its restore point: the picks, what the snapshot
  // archives, explicit consent to that scope, and the save. Start stays hidden until it is saved.
  function renderGuidedGate() {
    const show = view === 'installing' && guidedPending();
    guidedGate.hidden = !show;
    if (!show) {
      if (guidedGate.dataset.shown) {
        delete guidedGate.dataset.shown;
        guidedGate.replaceChildren();
      }
      return;
    }
    const selection = getGuided(machine);
    const ids = draft.tools.map(tool => tool.id);
    const summary = guidedBundleSummary(ids, {action: draft.action, proven: provenIds(machine), standard: standardDraft()});
    const saved = points.get(machine);
    const busy = pointsBusy(machine) || Boolean(saved?.unsettled || saved?.relist) || !readable(machine);
    const shown = JSON.stringify([machine, draft.action, ids, Boolean(draft.consent), selection.notice, summary.snapshotDisclosure, busy]);
    if (guidedGate.dataset.shown === shown) return;
    guidedGate.dataset.shown = shown;
    guidedGate.replaceChildren();

    const header = appendText(guidedGate, 'div', '');
    header.className = 'guided-header';
    appendText(header, 'h2', draft.action === 'manage' ? 'Save a restore point before the upgrade' : 'Save a restore point before setup');
    pill(appendText(header, 'span', ''), 'Required', 'warn');
    appendText(guidedGate, 'p', 'Start appears once a verified restore point is saved. Change the tools first if you need to.').className = 'hint';
    // A changed pick changes what the snapshot archives, so its consent is asked again.
    renderPicks(guidedGate, ids, next => { draft = {...draft, tools: guidedBundleSelection(next), consent: false}; });
    renderGuidedSummary(guidedGate, summary);
    const consent = appendText(guidedGate, 'label', '');
    consent.className = 'guided-consent';
    const box = document.createElement('input');
    box.type = 'checkbox';
    box.checked = Boolean(draft.consent);
    box.dataset.guidedConsent = '';
    box.addEventListener('change', () => {
      if (draft?.guided) draft = {...draft, consent: box.checked};
      render();
    });
    consent.append(box, appendText(consent, 'span', snapshotConsent));
    renderGuidedNotice(guidedGate, selection.notice);
    const save = appendText(guidedGate, 'button', 'Save restore point');
    save.id = 'guided-save';
    save.type = 'button';
    save.className = 'choice guided-start';
    save.disabled = busy || !draft.consent;
    save.addEventListener('click', saveGuidedPoint);
  }

  // A setup that an AI was doing: the fixed steps can finish it on the same server. An open session
  // ends first, and the restore point saved before it stays the one to roll back to.
  function renderFinishSetup(session, task) {
    const doing = finishStep();
    if (doing) {
      finishCard.hidden = false;
      if (finishCard.dataset.shown === doing) return;
      finishCard.dataset.shown = doing;
      finishCard.replaceChildren();
      appendText(finishCard, 'p', doing).setAttribute('role', 'status');
      return;
    }
    const left = draft?.machine === machine && !session ? undefined : unfinishedSetup();
    const ids = left?.ids ?? guidedGoalTools(session?.goal?.text);
    const show = view === 'installing' && (left ? !left.fixed : Boolean(session && task && ids.length && !session.goal.template &&
      guidedGoalMode(session.goal.text) === 'bundle' && !task.verdict?.startsWith('Delivered (')));
    finishCard.hidden = !show;
    if (!show) return;
    const busy = Boolean(session && task.pending) || waiting();
    const goal = task?.goal ?? session.goal.text;
    const shown = JSON.stringify([session?.identity, goal, Boolean(left), busy]);
    if (finishCard.dataset.shown === shown) return;
    finishCard.dataset.shown = shown;
    finishCard.replaceChildren();
    appendText(finishCard, 'h2', left ? 'Finish the setup' : 'Finish without the AI');
    appendText(finishCard, 'p', `${left ? 'The standard setup can finish this server without AI credit' : 'Farseed can finish this setup with its own fixed steps and without AI credit'}. It keeps what already works and adds what is missing.${session ? ' This ends the open work session first; the server keeps running.' : ''}`);
    if (goal.includes('\n\nAdditional instructions: ')) appendText(finishCard, 'p', 'Your written instructions are not part of the fixed steps. Ask the AI for them afterwards.');
    if (busy) appendText(finishCard, 'p', 'Wait until the running command has a result.').className = 'hint';
    const button = appendText(finishCard, 'button', 'Finish with the standard setup');
    button.type = 'button';
    button.id = 'finish-standard';
    button.disabled = busy;
    button.addEventListener('click', () => {
      button.disabled = true;
      finishSetup(machine);
    });
  }
  // One press finishes a setup. A stopped standard setup goes on in its own session. An AI's setup, or
  // one whose session is over, starts again with the same tools: an open session ends, the restore point
  // is looked up, and Start is pressed once that point is there. Its requirements keep their own approval.
  function finishSetup(name) {
    const {session, task} = work(name);
    const left = unfinishedSetup(name);
    const ids = left?.ids ?? guidedGoalTools(session?.goal?.text);
    if (!ids.length || waiting()) return;
    if (left?.fixed && task.status === 'paused') return goOn(task, session);
    // The setup screen says that a running command has to end first.
    if (session && task?.pending) return;
    finishing = {machine: name, session: session?.identity, ids, point: left?.point ?? guidedGoalPoint(session?.goal?.text), since: Date.now(), report};
    if (session) endSession(session.identity);
    refresh();
  }
  function advanceFinish() {
    if (draft?.finish?.pressed && report !== draft.finish.report && report.error && !work(draft.machine).session) draft.finish = false;
    if (!finishing) return;
    const {machine: name, session, ids, point, since} = finishing;
    if (work(name).session) {
      // The earlier session could not be ended: its own card offers the press again.
      if (work(name).session.identity !== session || (report !== finishing.report && report.error)) finishing = undefined;
      return;
    }
    // Without an answer about the restore points in time, a new one is asked for, as for every setup.
    const saved = points.get(name);
    if ((!freshPoints(name) || saved.unsettled || saved.relist) && !viewMissing.has(name) && Date.now() - since < 20000) return;
    finishing = undefined;
    // Only now is a rollback known that this phone has not seen.
    if (rollbackBars(name)) return;
    draftStandard(ids, point);
    draft.finish = {};
    view = 'installing';
  }
  // The same tools, under the same restore point when this phone still lists it as verified and it
  // covers them all. Otherwise a new one is saved first, as for every setup.
  function draftStandard(ids, point) {
    startAttempt = undefined;
    draft = guidedDraft(machine, 'bundle', ids);
    const listed = freshPoints(machine) ? points.get(machine) : undefined;
    const saved = (listed?.unsettled || listed?.relist ? [] : listed?.points ?? []).find(item => item.name === point && item.verified);
    if (saved && ids.every(tool => saved.tools?.includes(tool))) draft = {...draft, restorePoint: {name: saved.name, created_utc: saved.created_utc}};
  }
  // What a setup being finished is doing before its new session is there; undefined while it waits for the person.
  function finishStep() {
    if (view !== 'installing') return undefined;
    if (finishing?.machine === machine) return work(machine).session ? 'Ending the earlier work session. The server keeps running.' : 'Looking for the restore point saved before this setup\u2026';
    return draft?.finish && draft.machine === machine && draft.restorePoint && !work(machine).session ? 'Starting the standard setup\u2026' : undefined;
  }
  // Presses Start for the person who pressed Finish, once. A Start that is held back keeps its reason on screen.
  function pressStart() {
    if (!draft?.finish || draft.finish.pressed || !finishStep() || finishing || waiting()) return;
    if (rollbackBars(machine)) { draft.finish = false; return; }
    const button = [...document.querySelectorAll('[data-m2-start]')].find(node => node.closest('[data-work-machine]')?.dataset.workMachine === machine);
    draft.finish = button && !button.disabled ? {pressed: true, report} : false;
    if (draft.finish) button.click();
  }

  function renderRollbackSlot(slot, server, session, task) {
    const saved = server ? points.get(machine) : undefined;
    const assessment = server ? rollbackAssessment({
      task,
      session,
      pointsView: saved,
      readingPoints: pointsAsked(machine, 'view') || pointsAsked(machine, 'list'),
      rollback: rollbackNow(machine),
      health: healthView(machine),
      checksPassed,
    }) : {show: false};
    slot.hidden = !assessment.show;
    if (!assessment.show) {
      if (slot.dataset.shown) {
        delete slot.dataset.shown;
        slot.replaceChildren();
      }
      return;
    }
    const busy = pointsBusy(machine);
    const stop = busy || Boolean(session) || !readable(machine) || !freshPoints(machine) || Boolean(saved?.unsettled || saved?.relist);
    const shown = JSON.stringify([machine, assessment, busy, stop, session?.identity ?? null]);
    if (slot.dataset.shown === shown) return;
    slot.dataset.shown = shown;
    slot.dataset.tone = assessment.tone;
    slot.dataset.rollbackState = assessment.state;
    slot.replaceChildren();

    const header = appendText(slot, 'div', '');
    header.className = 'guided-header';
    appendText(header, 'h2', 'One-tap rollback');
    pill(appendText(header, 'span', ''), assessment.statusLabel, assessment.tone);
    const reason = appendText(slot, 'p', assessment.reason);
    reason.dataset.rollbackReason = '';
    markButton(slot, machine, assessment.mark);
    if (!['recommend', 'offer', 'pending', 'verified'].includes(assessment.state)) {
      reason.className = 'step-error';
      reason.setAttribute('role', 'alert');
    }
    if (assessment.pointName) {
      const label = assessment.boundToRun ? 'Pre-change restore point' : assessment.point?.before_rollback ? 'Safety restore point' : 'Restore point';
      const pointLine = appendText(slot, 'p', `${label} · ${assessment.stamp ?? 'time not listed'} (${assessment.pointName})`);
      pointLine.dataset.rollbackPoint = assessment.pointName;
      pointLine.dataset.rollbackWhen = assessment.stamp ?? '';
    }
    if (assessment.scope) {
      const text = rollbackScopeText(assessment.scope);
      const list = appendText(slot, 'ul', '');
      list.className = 'rollback-scope';
      list.dataset.rollbackScope = '';
      appendText(list, 'li', `Tools: ${assessment.scope.tools.join(', ') || 'Saved server state'}`);
      for (const line of text.restores) appendText(list, 'li', line);
      appendText(list, 'li', text.leaves).dataset.rollbackLeaves = '';
      appendText(list, 'li', text.verifiedMeans);
    }
    if (assessment.unavailable) {
      const note = appendText(slot, 'p', assessment.unavailable);
      note.className = 'hint';
      note.dataset.rollbackUnavailable = '';
    }
    if (assessment.needsSessionEnd && session) {
      const note = appendText(slot, 'p', 'End the open work session first, then tap Roll back.');
      note.className = 'hint';
      note.dataset.rollbackSessionNote = '';
      const end = appendText(slot, 'button', 'End session to roll back');
      end.type = 'button';
      end.className = 'choice';
      end.dataset.rollbackEndSession = session.identity;
      end.addEventListener('click', () => {
        end.disabled = true;
        endSession(session.identity);
      });
    }
    if (assessment.action) {
      const trigger = appendText(slot, 'button', assessment.action.label);
      trigger.type = 'button';
      trigger.className = 'choice rollback-trigger';
      trigger.dataset.guidedRollback = assessment.action.name;
      trigger.disabled = stop;
      trigger.addEventListener('click', () => openApproval({kind: 'restore', name: assessment.action.name}));
    }
  }

  function renderHealth(server, session) {
    const card = id('m11-health');
    card.hidden = !server;
    if (!server) return;
    const view = healthView(machine);
    const busy = checking(machine);
    const shown = JSON.stringify([machine, view, busy, Boolean(session)]);
    if (card.dataset.shown !== shown) {
      card.dataset.shown = shown;
      const meters = id('m11-health-meters');
      meters.replaceChildren();
      renderMeters(meters, view);
      const reading = known(machine).health;
      const up = reading?.state === 'read' ? reading.uptime_secs : undefined;
      id('m11-health-uptime').textContent = [
        up === undefined ? '' : `Up ${up >= 172800 ? `${Math.floor(up / 86400)} days` : up >= 7200 ? `${Math.floor(up / 3600)} hours` : `${Math.max(1, Math.floor(up / 60))} min`}`,
        view.failed?.length ? `Failed on the server: ${view.failed.join(', ')}` : '',
      ].filter(Boolean).join(' · ');
      renderServices(id('m11-health-services'), session ? {} : view, showLog);
      renderAdvice(view, session);
      const check = id('m11-check-now');
      check.disabled = busy || Boolean(session);
      check.textContent = busy ? 'Checking…' : 'Check now';
      id('m11-health-note').textContent = session ? 'A work session is open on this server. Health checks start again when it ends.'
        : view.kind === 'none' ? (busy ? 'Reading this server for the first time.' : 'Not checked yet.') + ' A check is free: it asks no AI and spends no sats.'
          : 'Free check: it asks no AI and spends no sats.';
    }
    const section = id('m11-log');
    const mine = log?.machine === machine ? log : undefined;
    section.hidden = !mine;
    const logShown = JSON.stringify(mine ?? null);
    if (section.dataset.shown === logShown) return;
    section.dataset.shown = logShown;
    id('m11-log-copied').textContent = '';
    if (!mine) {
      id('m11-log-lines').textContent = '';
      return;
    }
    id('m11-log-title').textContent = `${serviceName(mine.unit)} log`;
    id('m11-log-state').textContent = mine.pending ? 'Reading the last 200 lines…'
      : mine.error ?? `${mine.lines.length} line${mine.lines.length === 1 ? '' : 's'}, newest last.` +
        (mine.truncated ? ' Older lines or parts of long lines were left out.' : '');
    const lines = id('m11-log-lines');
    lines.textContent = (mine.lines ?? []).join('\n');
    lines.hidden = !mine.lines?.length;
    for (const name of ['m11-log-end', 'm11-log-copy']) id(name).hidden = !mine.lines?.length;
    lines.scrollTop = lines.scrollHeight;
  }

  function renderPoints(server, session, initial) {
    const card = id('m11-points');
    const saved = server ? points.get(machine) : undefined;
    const proven = server ? provenIds(machine) : [];
    const rows = saved?.points ?? [];
    const rollback = server && rollbackNow(machine);
    const handled = server && known(machine).handled;
    card.hidden = !server || (!rollback && !handled && (initial || !(proven.length || rows.length)));
    if (card.hidden) return;
    const busy = pointsBusy(machine);
    const held = busy || Boolean(session) || !readable(machine) || Boolean(saved?.unsettled);
    // The vault refuses every change until a required listing is read.
    const stop = held || Boolean(saved?.relist);
    const result = pointsResult(machine, rollback);
    const fresh = freshPoints(machine);
    const shown = JSON.stringify([machine, saved ?? null, proven, held, stop, busy, fresh, result, handled, rollback?.mark]);
    if (card.dataset.shown === shown) return;
    card.dataset.shown = shown;
    const [label, tone, text, offer] = result;
    const state = id('m11-points-state');
    state.replaceChildren();
    if (label && (!busy || rollback)) pill(appendText(state, 'span', ''), label, tone);
    appendText(state, 'span', `${label && (!busy || rollback) ? ' ' : ''}${rollback ? text : saved?.unsettled ? 'Checking what the last step did on the server…'
      : busy ? 'Working on the server…'
      : text || (session ? 'A work session is open on this server. Restore points wait until it ends.'
        : rows.length ? `${rows.length}${saved.more ? ` of ${rows.length + saved.more}` : ''} on this server. Saving and rolling back are free: no AI request, no sats.`
        : 'No restore point saved from this phone yet. Saving one is free: no AI request, no sats.')}`);
    markButton(state, machine, rollback?.mark);
    if (handled) {
      // The original safety point name dates the attempt even after it leaves the list.
      const {verdict, safety} = known(machine).warning;
      const stamp = /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z-/.exec(safety);
      const when = stamp ? `${stamp[1]}-${stamp[2]}-${stamp[3]} ${stamp[4]}:${stamp[5]}:${stamp[6]} UTC` : 'unknown time';
      appendText(state, 'br', '');
      appendText(state, 'span', `Rollback ${verdict?.kind ?? 'result unknown'} · attempt ${when} · marked as handled`);
    }
    const list = id('m11-points-list');
    list.replaceChildren();
    for (const point of rows) {
      const names = point.tools.map(tool => tools.find(item => item.id === tool)?.name ?? tool).join(', ');
      const row = appendText(list, 'li', '');
      row.dataset.point = point.name;
      appendText(row, 'span', `${pointWhen(point.created_utc)}${point.before_rollback ? ' · before a rollback' : ''} · ${names} · ${sizeText(point.bytes)}`);
      const side = appendText(row, 'span', '');
      side.className = 'health-service';
      pill(appendText(side, 'span', ''), point.verified ? 'Verified' : 'Not from this phone', point.verified ? 'ok' : '');
      if (!point.verified) continue;
      const button = appendText(side, 'button', 'Roll back');
      button.type = 'button';
      button.dataset.rollback = point.name;
      button.disabled = stop;
      button.setAttribute('aria-label', `Roll back to ${pointWhen(point.created_utc)}`);
      button.addEventListener('click', () => openApproval({kind: 'restore', name: point.name}));
    }
    id('m11-points-save').disabled = stop || !proven.length;
    const last = saved?.rollback;
    const undo = id('m11-points-undo');
    undo.hidden = !(fresh && !(saved.answered && last?.verdict?.kind === 'verified') && !saved.interrupted && !saved.unsettled_rollback &&
      rollback?.state !== 'pending' && ['verified', 'partial'].includes(last?.verdict?.kind) && rows.some(point => point.name === last.safety && point.verified));
    undo.disabled = stop;
    const finish = id('m11-points-finish');
    finish.hidden = !saved?.interrupted;
    finish.disabled = stop;
    const prune = id('m11-points-prune');
    prune.hidden = !(offer || rows.length + (saved?.more ?? 0) > 5);
    prune.disabled = stop;
    id('m11-points-refresh').disabled = held;
  }

  addEventListener('online', renderApproval);
  addEventListener('offline', renderApproval);
  function renderApproval() {
    if (approval && approval.state !== 'running' && (!ready || approval.machine !== machine || !['machine-detail', 'installing', 'ready'].includes(view))) approval = undefined;
    if (!approval) {
      if (approveDialog.open) approveDialog.close();
      // It waits for its own server's page and for any other window to close.
      if (!ready || !untold.has(machine) || !['machine-detail', 'installing', 'ready'].includes(view) || document.querySelector('dialog[open]')) return;
      approval = untold.get(machine);
      untold.delete(machine);
      approveDialog.showModal();
    }
    const {kind, state, then, undo, mandatoryRestore} = approval;
    id('m11-approve-title').textContent = kind === 'snapshot' ? (then || mandatoryRestore ? 'Save a restore point first' : 'Save a restore point')
      : kind === 'restore' ? (undo ? 'Undo the rollback' : 'Roll back this server') : 'Delete old restore points';
    const lines = id('m11-approve-lines');
    const shown = JSON.stringify(approval.lines ?? []);
    if (lines.dataset.shown !== shown) {
      lines.dataset.shown = shown;
      lines.replaceChildren();
      for (const line of approval.lines ?? []) appendText(lines, 'li', line);
    }
    const offline = kind === 'restore' && !navigator.onLine;
    id('m11-approve-state').textContent = state === 'ready' && offline ? 'A rollback needs a connection because the server may change before you reconnect.'
      : state === 'preview' ? 'Preparing the step…'
      : state === 'ready' ? `${mandatoryRestore ? 'This copy stays on this server and can include sign-in tokens, API keys and .env files kept in these folders. Rolling back to it later puts the covered settings and units back; it does not uninstall tools that were new. ' : then ? 'If the next change goes wrong, one tap brings this state back. ' : ''}Free: no AI request and no sats.`
      : state === 'running' ? (kind === 'snapshot' ? (approval.slow === 'waiting' ? `${approval.why ?? 'The connection was lost.'} The save may still be running on the server; this page checks until it knows. You can close this window.`
        : approval.slow ? `Still saving on the server. A large copy takes longer; this page waits for its end.${approval.why ? ` Last check: ${approval.why}` : ''}` : 'Saving on the server… A tool with much data can take a few minutes.') : kind === 'restore' ? 'Rolling back on the server. This can take a minute…' : 'Deleting on the server…')
      : approval.error ?? '';
    const yes = id('m11-approve-yes');
    yes.textContent = kind === 'snapshot' ? (then || mandatoryRestore ? 'Save and continue' : 'Save restore point')
      : kind === 'restore' ? (undo ? 'Undo rollback now' : 'Roll back now') : 'Delete old restore points';
    yes.hidden = state === 'failed';
    yes.disabled = state !== 'ready' || offline;
    const skip = id('m11-approve-skip');
    skip.hidden = !then || Boolean(mandatoryRestore);
    skip.disabled = state === 'running';
    const no = id('m11-approve-no');
    no.textContent = state === 'failed' || (state === 'running' && kind === 'snapshot') ? 'Close' : 'Cancel';
    no.disabled = state === 'running' && kind !== 'snapshot';
  }

  // The server named in the header opens a list of the others: one tap to switch.
  function renderSwitcher(screen) {
    const header = id('m4-header-name');
    const menu = id('m11-switcher');
    const names = screen === 'machine-detail' ? targets().map(server => server.machine).filter(name => !removed(name)) : [];
    const rows = names.length > 1 ? names.map(name => [name, serverStatus(name)]) : [];
    const shown = JSON.stringify([screen === 'machine-detail' ? machine ?? '' : '', rows]);
    if (header.dataset.shown === shown) return;
    header.dataset.shown = shown;
    menu.hidden = true;
    menu.replaceChildren();
    if (!rows.length) {
      header.textContent = screen === 'machine-detail' ? machine ?? '' : '';
      return;
    }
    header.replaceChildren();
    const toggle = appendText(header, 'button', machine ?? '');
    toggle.type = 'button';
    toggle.className = 'switcher-toggle';
    toggle.setAttribute('aria-haspopup', 'true');
    toggle.setAttribute('aria-label', `${machine}: switch server`);
    toggle.addEventListener('click', () => {
      menu.hidden = !menu.hidden;
      toggle.setAttribute('aria-expanded', String(!menu.hidden));
    });
    for (const [name, [text, tone]] of rows) {
      const choice = appendText(menu, 'button', '');
      choice.type = 'button';
      choice.dataset.switchServer = name;
      if (name === machine) choice.setAttribute('aria-current', 'true');
      appendText(choice, 'span', name);
      pill(appendText(choice, 'span', ''), text, tone);
      choice.addEventListener('click', () => {
        menu.hidden = true;
        if (name !== machine) showServer(name);
      });
    }
  }

  // The reminders before a server leaves the list. Nothing here touches the server, the relay or
  // an AI key: each is the operator's own step.
  function renderRemoval() {
    const server = target(machine);
    if (!server) return;
    const address = `${server.host}:${server.port}`;
    const kind = route(server);
    id('remove-server-title').textContent = `Remove ${machine}?`;
    id('m8-remove-summary').textContent = `${server.host} · ${server.user} · ${reach(server)}`;
    const steps = [
      kind === 'relay' && `On the server, stop farseed-relay agent. In your relay’s configuration, remove the server’s [[agent]] entry and ${address} from this browser’s [[client]] destinations, then restart the relay.`,
      !kind && 'If you configured a relay connector for this server, stop farseed-relay agent and remove its [[agent]] entry and client destination from your relay.',
      `On the server, remove this vault’s line from ~/.ssh/authorized_keys for ${server.user}, so this phone can no longer sign in.`,
      rented(machine) && 'A rented server keeps running until its paid period ends. Removing it here cancels nothing with the provider.',
    ].filter(Boolean);
    const list = id('m8-remove-steps');
    if (list.dataset.shown !== JSON.stringify(steps)) {
      list.dataset.shown = JSON.stringify(steps);
      list.replaceChildren();
      for (const step of steps) appendText(list, 'li', step);
    }
    const leftover = report.credit?.leftover;
    const placed = server.application_inference_keys?.length ?? 0;
    id('m8-remove-keys').textContent = [
      leftover?.count > 0 ? `${leftover.count === 1 ? 'An AI key' : `${leftover.count} AI keys`} left over from ended sessions ${leftover.count === 1 ? 'is' : 'are'} still active. Revoke stops ${leftover.count === 1 ? 'it' : 'them'} from being used.`
        : leftover?.incomplete ? 'The AI key list was incomplete, so a key left over from an ended session may not be listed. Check it on the AI credit screen.'
          : report.credit?.account ? 'No AI key left over from an ended session is known.'
            : 'This vault has no AI credit account, so it has no AI credit key to revoke.',
      placed > 0 && `${placed === 1 ? 'An AI key' : `${placed} AI keys`} created for this server’s tools ${placed === 1 ? 'stays' : 'stay'} on it and can spend up to ${placed === 1 ? 'its' : 'their'} limit until revoked. Removing the server here revokes nothing.`,
    ].filter(Boolean).join(' ');
    id('m8-review-keys').hidden = !(leftover?.count > 0 || leftover?.incomplete);
    const blocked = removalBlock();
    id('m8-remove-blocked').textContent = blocked;
    id('m8-remove-confirm').disabled = Boolean(blocked);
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
    const draftHere = draft?.machine === machine ? draft : undefined;
    // A reopened session has no draft: its saved goal names the action.
    const action = goalAction(session?.goal?.text) ?? draftHere?.action ?? goalAction(latest?.goal);
    const finding = snapshotFinding(latest, action);
    const server = target(machine);
    const problem = session && !latest?.verdict ? connectionProblem(latest?.pause_reason, server, pairKeys?.relay_pubkey) : undefined;
    // The relay entry to copy names this phone's relay key, which the worker reads once per unlock.
    if (['relay-key', 'relay-destination'].includes(problem?.id) && !pairKeys && !keysRequest) askPairingKeys();
    const goal = session?.goal?.text ?? draftGoal() ?? latest?.goal;
    // A guided run's restore point is the one its goal names, never another point on the server.
    const boundName = guidedGoalPoint(goal);
    const manualSave = Boolean(draftHere && !draftHere.guided && ['manage', 'repair'].includes(draftHere.action));
    const verification = taskVerification(latest, checksPassed);
    const degradedApplies = ['bundle', 'manage', 'repair'].includes(action);
    const stepInfo = guidedStepStates({
      connected: known(machine).health?.state === 'read',
      hasTarget: Boolean(server),
      problem,
      showRestore: isGuidedGoal(goal) || manualSave,
      restore: {
        saving: Boolean(approval && approval.machine === machine && approval.kind === 'snapshot' && approval.state === 'running'),
        point: boundName ? {name: boundName} : manualSave ? draftHere.restorePoint : undefined,
        skipped: manualSave && !draftHere.restorePoint,
      },
      task: latest,
      session,
      degradedApplies,
      health: server ? healthView(machine) : {kind: 'none'},
      checksPassed,
      finding,
      verification,
    });
    const passed = stepInfo.passed;
    const degradedNow = degradedApplies && server && healthView(machine).kind === 'attention';
    const left = draftHere && !session ? undefined : unfinishedSetup();
    const doing = finishStep();
    const standard = session?.goal?.template === standardSetup;
    const keyWork = [session?.goal?.text, latest?.goal].includes(hermesKeyGoal);
    id('installing-title').textContent = keyWork ? awaitsDecision(latest, session) ? 'Your approval is needed' : 'Giving Hermes an AI key' : doing ? 'Finishing the setup' : left ? 'This setup is not finished'
      : standard && awaitsDecision(latest, session) ? 'Your approval is needed' : draftHere?.finish && guidedPending() ? 'Save a restore point first' : ({
      repair: 'Diagnose & repair', health: 'Check server health', manage: 'Manage tools',
      backup: 'Back up settings', restore: 'Restore settings',
    })[action] ?? 'Setting up your server';
    const inferenceReady = report.poc_configuration?.key_set || (session?.credit_backed && report.credit?.can_start);
    const fixed = latest?.standard_setup && latest.standard_setup.help === null;
    id('m4-restore-inference').hidden = !session || inferenceReady || Boolean(fixed) || Boolean(left && session.credit_backed);
    renderFinishSetup(session, latest);
    // Which step runs and how many are left, in the first view of a phone.
    const steps = fixed && session && !latest.verdict ? latest.standard_setup : undefined;
    id('m2-setup-step').hidden = !steps || Boolean(doing);
    id('m2-setup-step').textContent = steps ? `${steps.done} of ${steps.total} steps done${steps.step ? ` · ${latest.status === 'paused' ? 'stopped at' : 'now'} ${steps.step}${steps.step === 'Hermes: install' && latest.status !== 'paused' ? ' · this one takes several minutes' : ''}` : ' · final checks'}` : '';
    // Why it stopped and what the ways on cost, before any press: the card below says the rest.
    if (steps?.failed && !keyWork && latest.status === 'paused') appendText(id('m2-setup-step'), 'span', steps.tries > 1 && !session.no_ai
      ? `Sorry, this step did not work after ${steps.tries} tries. An AI can look for the cause${inferenceReady ? '' : session.credit_backed ? ', with prepaid credit or your own AI key' : ', with your own AI key'}. Trying again${canRollBack(latest, session) ? ' and rolling back are' : ' is'} free: see below.`
      : 'Sorry, this step did not work. Trying again is free and repeats only what is not done yet.').className = 'setup-why';
    id('m2-plan-approvals').textContent = machine ?? '';
    // A request from the chat is shown in its own editable box below.
    id('m2-plan-goal').hidden = !goal || (!session && requestFor(machine) !== undefined);
    id('m2-goal-text').textContent = typeof goal === 'string' ? goal : '';
    const rows = id('m2-progress').children;
    restoreProgressRow.hidden = !stepInfo.showRestore;
    rows[2].firstChild.textContent = ({repair: 'Repair ', manage: 'Upgrade ', backup: 'Back up ', restore: 'Restore '})[action] ?? (keyWork ? 'Give Hermes the key ' : 'Install ');
    pill(rows[0].lastElementChild, ...stepInfo.connect);
    pill(rows[1].lastElementChild, ...stepInfo.restorePoint);
    pill(rows[2].lastElementChild, ...stepInfo.apply);
    pill(rows[3].lastElementChild, ...stepInfo.verify);
    renderConnectionHelp(problem);
    renderGuidedGate();
    renderRollbackSlot(workRollbackCard, view === 'installing' ? server : undefined, session, latest);
    const issue = finding
      ?? (verification.failedChecks.length ? `These checks failed: ${verification.failedChecks.join(', ')}.`
        : verification.kind === 'unconfirmed' ? `These checks reported no result: ${verification.missingChecks.join(', ')}.`
          : degradedNow ? 'One or more services are not running.'
            // A guided run is ready only on affirmative evidence for each tool it selected.
            : latest?.verdict && !passed && (verification.guided || (latest.id === undefined && !evidenceHolds(machine)))
              ? (verification.kind === 'unavailable' ? 'This run’s check results are not recorded, so its tools are not confirmed.'
                : `The run finished with findings (${latest.verdict}).`)
              : undefined);
    id('ready-title').textContent = keyWork && !issue ? 'Hermes can answer now' : finding ? `Review ${machine}’s settings checks`
      : issue ? `Review ${machine}’s verification checks`
      : ({
        health: `${machine} passed its health check`, backup: `${machine} settings are backed up`, restore: `${machine} settings are restored`,
      })[action] ?? `${machine} is ready!`;
    // A passed verification in plain words; the verifier's own verdict stays in the fold.
    const plain = passed ? (keyWork || ['health', 'backup', 'restore', 'repair'].includes(action) ? 'Checked and responding' : 'Installed and responding') : undefined;
    pill(id('m4-verdict'), issue ?? plain ?? latest?.verdict ?? '', issue || !passed ? 'warn' : 'ok');
    id('m13-verdict-fold').hidden = !plain;
    id('m13-verdict-details').textContent = plain ? latest.verdict : '';
    id('m4-checked').textContent = passed ? checkedText(latest.verdict) : '';
    id('m4-checked').hidden = !id('m4-checked').textContent;
    const verified = id('m4-verified-tools');
    if (view === 'ready') {
      verified.replaceChildren();
      const proven = provenTools(latest ? [latest] : [], checksPassed);
      renderToolNotes('m4-tool-notes', server, passed ? proven : []);
      for (const tool of proven) pill(appendText(verified, 'li', ''), tool.name, 'ok');
      for (const tool of unsupportedTools(latest)) {
        const item = appendText(verified, 'li', '');
        item.dataset.unsupportedTool = tool.id;
        pill(appendText(item, 'span', ''), `${tool.name}: not supported on this server`, 'warn');
        appendText(item, 'p', unsupportedText(tool)).className = 'hint';
      }
    }
    renderRollbackSlot(readyRollbackCard, view === 'ready' ? server : undefined, session, latest);
    // Connecting T3 Code is the next step after a setup; without it, the server's page is.
    const openServer = id('m4-open-server');
    const next = view === 'ready' ? renderConnect('ready', server, session, latest, passed && !issue) : undefined;
    openServer.classList.toggle('primary', !next);
    openServer.parentElement.classList.toggle('sticky-cta', !next);
    readyAction = next;
    const controls = id('m2-task-controls');
    const parent = view === 'machine-detail' ? id('m4-dashboard-logs') : id('m4-work-slot');
    if (controls.parentElement !== parent) parent.append(controls);
    const targets = tau('poc-targets').parentElement;
    const targetSlot = session || view === 'ready' ? tau('step-task-fold') : id('m4-start-slot');
    if (targets.parentElement !== targetSlot) targetSlot.append(targets);
    const awaitingPoint = guidedPending();
    for (const node of document.querySelectorAll('[data-work-machine]')) {
      // Start of a guided run appears only once its restore point is saved, and not for a setup that starts by itself.
      node.hidden = Boolean(machine && node.dataset.workMachine !== machine) || (awaitingPoint && Boolean(node.querySelector('[data-m2-start]')))
        || (Boolean(doing) && Boolean(node.querySelector('[data-m2-start]')))
        // An earlier session's work stays on the server's page; here it would read as this setup's state.
        || (view !== 'machine-detail' && node.dataset.startSession !== undefined && superseded(machine, node.dataset.startSession));
    }
  }

  let readyAction;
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
    const save = id('guided-save');
    if (guidedPending() && save?.checkVisibility()) return save;
    const finish = id('finish-standard');
    if (unfinishedSetup() && finish && available(finish)) return finish;
    return [...document.querySelectorAll('#m2-work [data-m2-start]')].find(available)
      ?? [...document.querySelectorAll('#m2-work button.main-action:not([data-end-session])')].find(available);
  }

  let creditScreen, creditReading = false;
  function renderCreditState(screen) {
    const opened = screen === 'ai-credit' && creditScreen !== screen;
    creditScreen = screen;
    const section = tau('credit');
    const configure = tau('credit-configure');
    const continueButton = id('m4-credit-continue');
    const note = id('m4-credit-note');
    const invoiceBar = id('m4-credit-invoice-bar');
    const invoiceButton = tau('credit-invoice');
    const status = tau('credit-status');
    status.hidden = false;
    if (screen === 'ai-own') {
      configure.hidden = true;
      continueButton.hidden = true;
      note.hidden = true;
      id('tau-step-credit-fold').open = true;
      return;
    }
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
    // An own-key session is restored with its key: the screen says nothing about credit.
    id('ai-credit-title').textContent = byoRestore ? 'Re-enter your AI key' : unresolved ? 'AI credit payment' : 'Add AI credit';
    status.hidden = byoRestore;
    // Work may have spent credit since the last reading.
    if (opened && !byoRestore && report.credit?.account && navigator.onLine) {
      creditReading = true;
      post?.({credit_request: {action: 'check'}});
    }
    const reading = ' · reading the current figure…';
    if (creditReading && !status.textContent.endsWith(reading)) status.append(reading);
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
      continueButton.textContent = gateFlow ? 'Continue to your AI' : !topUp ? 'Continue to setup' : target(machine) ? 'Done — back to server' : 'Done — back to servers';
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
      note.textContent = reviewingKeys ? 'A leftover AI key shows below with Revoke. Tap Back when finished.'
        : creditWait?.ownKey ? 'Your setup waits where it stopped. Add a small amount of credit, or open “Use your own AI key” below and keep the model name shown there. The AI then goes on with that step. If the key is refused because another open session uses a different model, end that session first. To go back to the free choices, tap Back.'
        : 'Add more credit below, or tap Back when finished.';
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
      place(action, 'before', stickyAction);
      action.classList.add('primary');
      stickyAction.append(action);
    }
  }

  // The work session that needs the person, named on the AI screens in the setup screen's words. A
  // setup that is not finished is named on every first screen, with the free way to finish it.
  function renderWorkNotice() {
    const names = !ready || waiting() ? [] : [...new Set([...(report.sessions ?? []).flatMap(session => session.bound_set ?? []),
      ...targets().map(server => server.machine)])].filter(name => !removed(name));
    // A drafted task hides the server's earlier one from its page, but not from this notice.
    const outcome = name => draft?.machine === name && !work(name).session && startAttempt?.machine !== name
      ? {task: work(name).task ?? target(name)?.latest_work} : workOutcome(name);
    const works = names.map(name => ({name, ...(outcome(name).task && unfinishedSetup(name)
      ? {state: 'not finished', needs: true, left: unfinishedSetup(name)} : describeWork(outcome(name), report))}))
      .filter(work => work.left || (work.state && view !== 'home'));
    const shown = works.find(work => work.needs && work.state !== 'ended') ?? works.find(work => work.needs) ?? works[0];
    const others = works.length - 1;
    const notice = id('m15-work');
    // Someone who just asked for the AI's help with a stopped setup came from that setup.
    notice.hidden = !shown || (view === 'ai-credit' && Boolean(creditWait));
    notice.classList.toggle('needs-you', Boolean(shown?.needs));
    const say = (node, text) => { if (id(node).textContent !== text) id(node).textContent = text; };
    const left = shown?.left;
    const step = left?.fixed && left.task.standard_setup?.step;
    say('m15-work-state', left ? `The setup of ${shown.name} is not finished.` : shown ? `Work session for ${shown.name}: ${shown.state}.` : '');
    say('m15-work-reason', left ? `${step ? `It stopped at \u201c${step}\u201d. ` : ''}The standard setup can finish it without AI credit. What already works stays.` : shown?.reason ?? '');
    say('m15-work-others', others > 0 ? `${others} other server${others === 1 ? ' has a work session' : 's have work sessions'} too.` : '');
    const open = id('m15-work-open');
    say('m15-work-open', left ? 'Finish with the standard setup' : 'Open setup');
    open.classList.toggle('featured', Boolean(left));
    open.dataset.workServer = shown?.name ?? '';
    open.setAttribute('aria-label', !shown ? 'Open setup' : left ? `${open.textContent}: ${shown.name}` : `Open setup for ${shown.name}`);
  }

  function render() {
    const welcome = !welcomed && (report.state === 'none' || (vaultMissing && report.state === 'starting'));
    const screen = ceremony ? 'vault-seed' : ready ? view : welcome ? 'welcome' : report.state === 'none' ? 'vault-create' : 'vault-unlock';
    const changed = body.dataset.screen !== screen;
    if (changed || !body.dataset.vaultState) {
      for (const [node, screens] of regions) node.toggleAttribute('data-off-screen', !screens.includes(screen));
    }
    body.dataset.screen = screen;
    id('m7-checking').hidden = !waiting();
    renderWorkNotice();
    pressStart();
    body.dataset.vaultState = ready ? 'open' : ceremony ? 'ceremony' : report.state ?? 'starting';
    tau('store-state').textContent = ready ? 'Vault open' : ceremony ? 'Back up vault'
      : report.state === 'locked' ? 'Vault locked' : report.state === 'none' ? 'Set up vault' : 'Opening vault';
    id('vault-title').textContent = ceremony ? 'Save your recovery phrase' : report.state === 'none' ? (restoring ? 'Restore your vault' : 'Create your vault')
      : report.state === 'locked' ? 'Unlock your vault' : 'Your vault';
    const back = id('m4-back');
    back.hidden = !ready || !backScreen();
    back.textContent = view === 'machine-detail' ? '← Servers' : '← Back';
    document.querySelector('.brand').hidden = !back.hidden;
    // Opening a list reads every server once; the open server is read again when its
    // reading is a minute old.
    if (!['home', 'ai-chat'].includes(screen)) homeChecked = false;
    else if (!homeChecked && !waiting() && navigator.onLine && document.visibilityState === 'visible') {
      homeChecked = true;
      checkHealth(targets().map(server => server.machine));
    }
    if (ready && navigator.onLine && document.visibilityState === 'visible') autoCheck(statusNames(screen).filter(name =>
      (screen === 'machine-detail' && name === machine && due(name)) || (points.get(name)?.rollback_at && !known(name).health &&
        Math.abs(Date.now() - (attempted.get(name) ?? 0)) >= refreshEvery)));
    // What the vault already knows of the restore points of the servers on this screen: nothing is
    // sent to a server. A read that failed is asked for again by the timer.
    for (const name of ready ? statusNames(screen) : []) {
      if ((!points.has(name) || stale(name)) && !viewMissing.has(name) && !pointsAsked(name)) askPoints(name, {kind: 'view'});
    }
    renderSwitcher(screen);
    renderApproval();
    if (screen === 'home') renderDevices();
    // The standard setup skips the credit step.
    const steps = path === 'rent' ? rentSteps.filter(name => name !== 'ai-credit' || !standardDraft() || screen === name) : path === 'pair' && !(screen === 'machine-detail' && !needsInitialGoal()) ? pairSteps : [];
    const step = steps.indexOf(screen) + 1;
    id('m4-step').textContent = step ? `Step ${step} of ${steps.length}` : '';
    const meter = id('m4-wizard-progress');
    meter.hidden = !step;
    meter.max = steps.length;
    meter.value = step;
    renderServers();
    renderBundle();
    const dashboardAction = screen === 'machine-detail' ? renderDashboard() : undefined;
    if (screen === 'remove-server') renderRemoval();
    renderWork();
    if (screen !== 'installing') {
      approvalVisible = false;
      document.querySelector('.focused-approval')?.classList.remove('focused-approval');
    }
    renderCreditState(screen);
    if (ready && !purchase().phase && orderStepText[screen]) tau('step-machine-status').textContent = orderStepText[screen];
    renderAction(screen === 'installing' ? installingAction() : screen === 'ready' ? readyAction : dashboardAction);
    if (ready) updateOffers();
    id('m2-connection-summary').textContent = ready && pairValue('host') ? `${pairValue('user')}@${pairValue('host')}:${pairValue('port')}` : '';
    id('m13-connection-pin').textContent = ready ? pairValue('pin') : '';
    // The approval names the access chosen for this login. Another choice is approved anew.
    const rights = pairValue('elevation') === 'none' ? 'with the rights that login has' : 'as administrator without a password (sudo -n)';
    if (id('m4-pair-rights').textContent !== rights) {
      id('m4-pair-rights').textContent = rights;
      tau('poc-approve-access').checked = false;
    }
    if (screen === 'pair-confirm' || screen === 'pair-connect') {
      renderDiagnosis();
      id('m2-copy-pair-command').disabled = !pairKeys;
    }
    // A save the vault refused says why in its own plain words; anything else is not shown raw.
    const raw = tau('step-machine-error').textContent;
    const error = !raw || /^[A-Z][^;:{}]*\.$/.test(raw) ? raw : 'The server could not be saved. Check the details and try again.';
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
    finishStep: () => finishStep() && `${machine}: ${finishStep()}`,
    superseded: task => superseded(task.machine, task.start_session),
    // Whether a task is a bundle setup that stopped and that the standard setup can finish.
    unfinished: task => unfinishedSetup(task.machine)?.task === task, receiveHealth, receivePoints, receiveDevices,
    receiveConnect: data => { if (ready) t3link.receive(data); }, workerChanged, tick: tickHealth,
    // A held step was sent or cancelled: the server's restore points are shown from the vault again.
    heldSettled: name => {
      if (pointResults.get(name)?.[2] === 'Held — sends when you are back online.') pointResults.delete(name);
      if (ready && target(name)) askPoints(name, {kind: 'view'});
    },
    selectedMachine() { return machine; }, relayAccess,
    // A task card's own Restore button, for the server on screen.
    restoreInference(name) { if (ready && name === machine) restoreInference(); },
    // The AI gate and conversation move between screens only through these.
    view: () => (ready ? view : undefined),
    go(next) { if (ready) go(next); },
    gateFlow: () => gateFlow,
    setGateFlow(flow) { gateFlow = flow; },
    // A chat's request goes with the path it opens: a rented server gets it as its first goal.
    startPath(next, request) {
      start(next);
      if (!ready || next !== 'rent' || !request) return;
      chatRequest = request;
      refresh();
    },
    // A saved server opened from the chat with a request: its work screen, with that goal to edit.
    openWithRequest(name, request) {
      if (!ready || !target(name)) return;
      showServer(name);
      if (!request || work(name).session) return;
      draft = {action: 'request', machine: name, tools: [], extra: request};
      prepareWork();
    },
    hasServer: name => Boolean(target(name)) && !removed(name),
    showServer(name) { if (ready && target(name)) showServer(name); },
    openTopUp() {
      if (!ready) return;
      topUp = !gateFlow;
      topUpBaseline = (report.credit?.invoices ?? []).filter(item => item.outcome === 'paid').length;
      go('ai-credit');
    },
    removeFromList,
    // A page of the server's rental, also for a server that was never saved.
    showRented(name, next) {
      if (!ready) return;
      machine = name;
      path = undefined;
      go(next);
    },
    reviewPurchase() { rental?.use(false); path = 'rent'; reviewRequested = true; },
    // The second provider's rental uses the same three screens.
    browseRentals() {
      if (!ready) return;
      if (!['home', 'ai-chat'].includes(startFrom)) startFrom = 'home';
      path = 'rent';
      machine = undefined;
      catalogueRequested = purchaseOpen();
      go('rent-server');
    },
    reviewRental() {
      if (!ready) return;
      path = 'rent';
      go('rent-confirm');
    },
    showRental(name) {
      if (!ready) return;
      path = 'rent';
      machine = name;
      go('rent-pay');
    },
    approveRental(name) {
      if (!ready) return;
      path = 'rent';
      machine = name;
      setRentalGoal();
      go('rent-pay');
    },
    // The rented server is saved. Its setup opens where the person watched the order.
    handOverRental(name, watched) {
      if (!ready || !target(name)) return;
      if (watched) {
        path = 'rent';
        if (draft) draft.machine = name;
        setUpRented(name);
      }
      refresh();
    },
    approvePurchase(name) {
      if (purchase().phase === 'terms_changed') return;
      machine = name;
      path = 'rent';
      if (view === 'rent-confirm') setRentalGoal();
    },
    // Before the engine is up, the browser's storage already shows whether a vault can exist.
    noVault() {
      vaultMissing = true;
      render();
    },
    leaveWelcome() {
      welcomed = true;
      render();
    },
    setDefaultRelay(value) {
      if (relayEdited) return;
      if (relayBeforeCode !== undefined) relayBeforeCode = value;
      else tau('poc-relay').value = value;
    },
    // The names in the server list just exported: the home prompt compares saved servers with them.
    exported(names, pass) {
      fleet.exported = new Set(names);
      fleet.exportedPass = pass ?? null;
      writeFleet();
      refresh();
    },
    setVault(value) {
      if (vault === value || !/^[A-Za-z0-9_-]{22}$/.test(value)) return;
      vault = value;
      fleet = readFleet(vault);
    },
    connect,
    receivePairingKeys,
    receiveTrial,
    // The AI was turned on from the gate for an install: the install goes on.
    continueAfterAi() {
      if (!ready || !installAfterAi || !target(installAfterAi)) return false;
      machine = installAfterAi;
      installAfterAi = undefined;
      gateFlow = null;
      go('installing');
      return true;
    },
    startWork,
    // The tools of a standard setup about to start on this server, or undefined.
    standardFor: name => draft?.machine === name && standardDraft() && !work(name).session
      ? standardOptions(draft.tools.map(tool => tool.id)) : undefined,
    addCredit,
    canRollBack,
    showRollback() {
      workRollbackCard.scrollIntoView({block: 'center'});
      workRollbackCard.querySelector('button:not(:disabled)')?.focus({preventScroll: true});
    },
    goalFor(name) {
      return draft?.machine === name && draft.action !== 'request' && !work(name).session ? draftGoal() : undefined;
    },
    requestFor: name => requestFor(name),
    // Why work cannot start on a server, or undefined. Each command is recorded on the server
    // before it runs, so a disk the last reading found 90% full or more holds Start.
    startBlock(name) {
      const reading = known(name).health;
      if (reading?.state !== 'read' || work(name).session) return undefined;
      const disk = share(reading.disk_total - reading.disk_available, reading.disk_total);
      return disk >= 90 ? {
        text: `The disk on ${name} is ${disk}% full. Farseed writes a record of each command on the server before it runs, so work cannot start until there is room. Free some space by hand, then tap Check now on the server’s page.`,
        command: diskCheck,
      } : undefined;
    },
  };
}
