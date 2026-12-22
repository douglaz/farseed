// The Standard AI Bundle's install, configuration, upgrade and health recipes. Each recipe is plain
// data so the goal sent to the model, the machine page and the tests read the same facts.
// `checks` are the exact read-only commands whose successful output proves a tool is installed;
// `service` names the system unit whose verified running state proves a long-lived tool is up.
// `advisory` checks inform the report but can fail on a good install, so they never withdraw proof.
// `localBin` is a command its installer puts in the login user's ~/.local/bin; `npm` tools need Node.
// `settings` are the paths in the login user's home that a settings backup copies.
// `npmPackage` is the package an npm tool is installed from.

const recipeApprovals = 'Ask the operator before any sign-in, API key or credential entry, subscription or paid action; never read, print or copy secrets.';

export const recipes = [
  {
    id: 'hermes', name: 'Hermes', role: 'default mobile assistant',
    docs: 'https://hermes-agent.nousresearch.com/docs/getting-started/installation',
    install: 'curl -fsSL https://raw.githubusercontent.com/NousResearch/hermes-agent/main/scripts/install.sh | bash',
    configure: 'Run its gateway as the login user with hermes gateway run under the system unit hermes.service, enabled at boot. Use the absolute path to the login user’s hermes executable in ExecStart. Change settings with hermes config set; keys belong in ~/.hermes/.env only after operator approval.',
    upgrade: 'hermes update, then hermes config check and hermes config migrate if the check asks for it.',
    preserve: ['~/.hermes/config.yaml', '~/.hermes/.env', '~/.hermes/'], settings: ['~/.hermes/'],
    service: 'hermes.service', localBin: 'hermes',
    checks: ['hermes --version', 'hermes config check'],
  },
  {
    id: 'openclaw', name: 'OpenClaw', role: 'messaging gateway assistant',
    docs: 'https://docs.openclaw.ai/install',
    install: 'npm install -g openclaw@latest (Node 22.16 or newer; Node 24 recommended), then openclaw onboard', npm: true, npmPackage: 'openclaw',
    configure: 'Run its gateway as the login user with openclaw gateway run under the system unit openclaw.service, enabled at boot. Set gateway.mode to local and gateway.bind to loopback in openclaw.json. Use the absolute path to the login user’s openclaw executable in ExecStart.',
    upgrade: 'npm install -g openclaw@latest, then openclaw config validate.',
    preserve: ['~/.openclaw/openclaw.json', '~/.openclaw/workspace/', '~/.openclaw/'], settings: ['~/.openclaw/'],
    service: 'openclaw.service',
    checks: ['openclaw --version', 'openclaw config validate'],
  },
  {
    id: 'claude-code', name: 'Claude Code', role: 'coding agent CLI',
    docs: 'https://docs.claude.com/en/docs/claude-code/setup',
    install: 'curl -fsSL https://claude.ai/install.sh | bash',
    configure: 'Install for the login user; leave sign-in to the operator.',
    upgrade: 'claude update, then claude doctor.',
    preserve: ['~/.claude/', '~/.claude.json'], settings: ['~/.claude/', '~/.claude.json'],
    checks: ['claude --version', 'claude doctor'], advisory: ['claude doctor'], localBin: 'claude',
  },
  {
    id: 'codex', name: 'Codex', role: 'coding agent CLI',
    docs: 'https://developers.openai.com/codex/cli',
    install: 'npm install -g @openai/codex', npm: true, npmPackage: '@openai/codex',
    configure: 'Install for the login user; leave sign-in to the operator.',
    upgrade: 'npm install -g @openai/codex@latest, then codex --version.',
    preserve: ['~/.codex/config.toml', '~/.codex/'], settings: ['~/.codex/'],
    checks: ['codex --version'],
  },
  {
    id: 'antigravity', name: 'Antigravity', role: 'agent CLI, command agy',
    docs: 'https://antigravity.google/docs/cli/install',
    install: 'curl -fsSL https://antigravity.google/cli/install.sh | bash (installs agy to ~/.local/bin)',
    configure: 'Install for the login user; leave sign-in to the operator.',
    upgrade: 'Rerun the official installer, then agy --version.',
    preserve: ['~/.antigravity/', '~/.config/Antigravity/'], settings: ['~/.antigravity/', '~/.config/Antigravity/'],
    checks: ['agy --version'], localBin: 'agy',
  },
];

// Distribution profiles, matched on ID and then ID_LIKE in /etc/os-release.
const apt = {
  prereqs: 'apt-get update && apt-get install -y curl ca-certificates git',
  node: 'Node 24 from https://deb.nodesource.com/setup_24.x when Node is missing or older than 22.16',
  units: '/etc/systemd/system', shellProfile: '~/.profile',
};
export const distros = [
  {id: 'debian', name: 'Debian', hint: 'ID=debian, or ID_LIKE names debian but not ubuntu', ...apt},
  {id: 'ubuntu', name: 'Ubuntu', hint: 'ID=ubuntu, or ID_LIKE names ubuntu', ...apt},
  {
    id: 'arch', name: 'Arch Linux', hint: 'ID=arch, or ID_LIKE names arch',
    prereqs: 'pacman --noconfirm -S --needed curl ca-certificates git using current package lists; if the lists need a refresh, ask before a full pacman -Syu upgrade',
    node: 'pacman --noconfirm -S --needed nodejs npm using the same package lists',
    units: '/etc/systemd/system', shellProfile: '~/.bash_profile',
  },
];

export const recipeFor = id => recipes.find(item => item.id === id);

// What a restore point covers for these tools, in the closed form the fixed restore-point steps
// take: names, home paths, a unit and the tool's own checks. No field is a command to run as is.
export const restoreTools = ids => recipes.filter(item => ids.includes(item.id)).map(item => ({
  id: item.id, paths: item.preserve, service: item.service ?? null, local_bin: item.localBin ?? null,
  npm: item.npmPackage ?? null, checks: item.checks, advisory: item.advisory ?? [],
}));

const recipeBackup = 'Before editing any existing configuration or unit file, copy it to a timestamped backup next to it with cp -a. Use an unused FILE.bak-YYYYMMDDTHHMMSSZ name in UTC and keep every earlier backup. A re-run changes only what is missing or broken and never replaces user settings, keys or state. After an edit run the tool’s config check and, where applicable, start its service or restart it if it was running. If validation or activation fails, for each edited file restore that backup or remove the file if it was created by this change. Reload systemd and restore the previous service state where applicable, then report the rollback.';

const distroRule = 'Read /etc/os-release first and follow the matching system; on any other system stop and ask the operator.';

const loginRule = 'as the login user, with sudo -u LOGIN -H and each tool’s absolute path, because root’s PATH and home differ.';

// How each distribution prepares, wires and reloads the chosen tools.
function distroLines(chosen) {
  const local = chosen.map(item => item.localBin).filter(Boolean);
  const services = chosen.some(item => item.service);
  const npm = chosen.some(item => item.npm);
  const lines = distros.map(distro => `- ${distro.name} (${distro.hint}): prerequisites with ${distro.prereqs}${
    npm ? `; ${distro.node}` : ''}${
    services ? `; units in ${distro.units}` : ''}${
    local.length ? `; PATH in ${distro.shellProfile}` : ''}.`);
  const wiring = [
    services && 'After writing a unit run systemctl daemon-reload, then systemctl enable --now for it.',
    npm && 'Use the login user’s writable npm prefix. If the default prefix requires root, pass --prefix "$HOME/.local" to npm install -g and use that prefix’s bin directory for checks and service commands.',
    local.length && `The installers put ${local.join(', ')} in the login user’s ~/.local/bin: add that directory to the login user’s PATH when it is missing, and use absolute executable paths for non-login shells.`,
    `If commands run as root, run the installers and tool checks ${loginRule}`,
  ].filter(Boolean).join(' ');
  return `${distroRule}\n${lines.join('\n')}\n${wiring}`;
}

const checkRule = 'Run each check as its own command so its result is recorded.';

const toolLines = (items, part) => items.map(item => `- ${part(item)}`).join('\n');

const checksFor = item => [item.service && `systemctl is-active ${item.service}`, ...item.checks.map(check =>
  item.advisory?.includes(check) ? `${check} (advisory only)` : check)].filter(Boolean).join('; ');

// Recipe guidance appended to a goal; `selected` holds {id, name} entries from the bundle picker.
export function recipeGuidance(action, selected) {
  const chosen = selected.length ? selected.map(tool => recipeFor(tool.id)).filter(Boolean) : recipes;
  if (action === 'bundle') {
    return `${distroLines(chosen)}\nRecipes (official sources):\n${toolLines(chosen, item =>
      `${item.name} (${item.role}): install with ${item.install}; ${item.configure} Preserve ${item.preserve.join(', ')}. Verify with ${checksFor(item)}. Docs: ${item.docs}`)}\n${checkRule} ${recipeBackup} ${recipeApprovals}`;
  }
  if (action === 'manage') {
    return `${distroLines(chosen)}\nRecipes (official sources):\n${toolLines(chosen, item =>
      `${item.name}: check with ${checksFor(item)}; upgrade with ${item.upgrade} Preserve ${item.preserve.join(', ')}.`)}\n${checkRule} ${recipeBackup} ${recipeApprovals}`;
  }
  if (action === 'repair') {
    return `${distroLines(chosen)}\nCompare against these recipes:\n${toolLines(chosen, item =>
      `${item.name}: ${item.service ? `unit ${item.service}; ` : ''}checks ${checksFor(item)}; install with ${item.install}; data ${item.preserve.join(', ')}.`)}\n${checkRule} ${recipeBackup} ${recipeApprovals}`;
  }
  if (action === 'health') {
    return `For Standard AI Bundle tools present on the machine, run only these read-only checks:\n${toolLines(recipes, item =>
      `${item.name}: ${checksFor(item)}`)}\n${checkRule} If commands run as root, run the tool checks ${loginRule}`;
  }
  if (action === 'backup') {
    return `Settings to copy when present, and each tool’s read-only checks:\n${toolLines(recipes, item =>
      `${item.name}: ${item.settings.join(', ')}; checks ${checksFor(item)}`)}\n${checkRule} If commands run as root, make the backup and run the tool checks ${loginRule}`;
  }
  if (action === 'restore') {
    return `Each tool’s settings, service and checks:\n${toolLines(recipes, item =>
      `${item.name}: ${item.settings.join(', ')}; ${item.service ? `restart ${item.service}; ` : ''}checks ${checksFor(item)}`)}\n${checkRule} If commands run as root, copy the settings and run the tool checks ${loginRule}`;
  }
  return '';
}

// A settings backup is one directory per backup in the login user’s home, named for the UTC time
// it was taken. Earlier backups are never replaced.
export const backupHome = '~/.farseed/backups';
// The same read-only command before and after the operation distinguishes newly saved copies
// from old ones. End markers let the page refuse incomplete command output.
export const listBackups = 'home=$(getent passwd "${SUDO_USER:-$(id -un)}" | cut -d: -f6) && test -n "$home" && ' +
  'dir="$home/.farseed/backups" && printf "Backups:\\n" && ' +
  '{ if test -e "$dir"; then find "$dir" -regextype posix-extended -mindepth 1 -maxdepth 1 -type d ' +
  "-regex '.*/[0-9]{8}T[0-9]{6}Z(-before-restore)?' -printf '%f\\n'; fi; } && printf 'End backups.\\n'";

export function validBackupStamp(stamp) {
  if (typeof stamp !== 'string') return false;
  const iso = stamp.replace(/^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/, '$1-$2-$3T$4:$5:$6.000Z');
  if (iso === stamp) return false;
  const date = new Date(iso);
  return Number.isFinite(date.getTime()) && date.toISOString() === iso;
}

function completedCommands(task) {
  return (task.completed ?? []).filter(([, tool]) => tool?.name === 'exec' && tool.arguments?.machine === task.machine);
}

function backupListing(result) {
  if (result?.exit_status !== 0 || typeof result.stdout !== 'string') return;
  const lines = result.stdout.trimEnd().split(/\r?\n/);
  if (lines.shift() !== 'Backups:' || lines.pop() !== 'End backups.') return;
  return lines.filter(name => validBackupStamp(name.replace(/-before-restore$/, '')));
}

export function newSnapshot(task, undo) {
  const lists = completedCommands(task).filter(([, tool]) => tool.arguments.command === listBackups);
  if (lists.length < 2) return;
  const before = backupListing(lists[0][2]?.content);
  const after = backupListing(lists.at(-1)[2]?.content);
  if (!before || !after) return;
  return after.filter(name => name.endsWith('-before-restore') === undo && !before.includes(name)).sort().at(-1);
}

// Older backup goals recorded the full path instead of doing two directory reads.
const backupPath = /(?:^|\s)(?:~|\/[^\s]*)\/\.farseed\/backups\/(\d{8}T\d{6}Z)(?=\s|$)/g;
const backupGoal = 'Back up the settings of the AI tools';
export function latestBackup(tasks) {
  const stamps = tasks.flatMap(task => {
    if (!task?.goal?.startsWith(backupGoal) || !task.verdict?.startsWith('Delivered (')) return [];
    if (task.goal.includes(listBackups)) return [newSnapshot(task, false)].filter(Boolean);
    return completedCommands(task).flatMap(([, , outcome]) => outcome?.content?.exit_status === 0
      ? [...(outcome.content.stdout ?? '').matchAll(backupPath)].map(match => match[1]).filter(validBackupStamp) : []);
  });
  return stamps.sort().at(-1);
}

const versionOutput = /\b\d+\.\d+(?:\.\d+)?\b/;

// A check command as the model may run it: the exact recipe command, optionally through sudo as the
// login user, an absolute or home-relative path to the binary, and stderr folded into stdout.
function matchesCheck(command, check) {
  if (typeof command !== 'string') return false;
  const [binary, ...rest] = check.split(' ');
  const escaped = rest.map(word => word.replace(/[.*+?^${}()|[\]\\-]/g, '\\$&')).join(' ');
  return new RegExp(`^(?:sudo (?:-[nH] )*-u [A-Za-z0-9_][A-Za-z0-9_-]* (?:-[nH] )*)?(?:(?:~|/)[A-Za-z0-9._/-]*/)?${binary} ${escaped}(?: 2>&1)?$`)
    .test(command.trim());
}

// The task's newest recorded result of one check on its own machine.
function checkResult(task, check) {
  for (const [, tool, outcome] of [...(task.completed ?? [])].reverse()) {
    if (tool?.name !== 'exec' || (tool.arguments?.machine !== undefined && tool.arguments.machine !== task.machine) ||
        !matchesCheck(tool.arguments?.command, check)) continue;
    if (Number.isInteger(outcome?.content?.exit_status)) return outcome.content;
  }
}

// What the page's own verification read about the tool's service: true, false or nothing.
function serviceRunning(task, item) {
  if (!item.service || !Array.isArray(task.read_plan)) return undefined;
  const seen = task.read_plan.map((read, index) => read?.kind === 'running' && [item.id, item.service].includes(read.service?.name)
    ? task.verification?.[index]?.observation : undefined).filter(observation => observation?.kind === 'running');
  if (seen.some(observation => observation.value === false)) return false;
  return seen.some(observation => observation.value === true) || undefined;
}

// A finished task can prove a running service or a CLI install, or withdraw prior proof (false).
// Only tasks whose delivery checks passed can prove an install;
// any finished task can disprove one.
function taskEvidence(task, item, checksPassed) {
  if (!task?.verdict) return undefined;
  const running = serviceRunning(task, item);
  if (running === false) return false;
  const decisive = item.checks.filter(check => !item.advisory?.includes(check));
  // The page's verification runs after every command, so it outranks an earlier unit check.
  if (item.service && running === undefined) decisive.push(`systemctl is-active ${item.service}`);
  if (decisive.some(check => (checkResult(task, check)?.exit_status ?? 0) !== 0)) return false;
  if (!checksPassed(task)) return undefined;
  if (running) return 'service';
  return versionOutput.test(checkResult(task, item.checks[0])?.stdout ?? '') ? 'cli' : undefined;
}

// Every recipe tool as {id, name, how}, from the newest finished task that holds evidence for it:
// `how` is 'service' or 'cli' when proven, 'failed' when a newer check withdrew an earlier proof,
// or undefined: a tool that was never proven may simply not be installed. `tasks` are newest first.
// `known` holds each tool's `how` from tasks older than these, which the report no longer carries.
export function toolStates(tasks, checksPassed, known = {}) {
  return recipes.map(item => {
    const evidence = tasks.map(task => taskEvidence(task, item, checksPassed)).filter(found => found !== undefined);
    const earlier = Object.hasOwn(known, item.id) ? known[item.id] : undefined;
    const how = evidence.length ? evidence[0] || (evidence.some(Boolean) || earlier ? 'failed' : undefined) : earlier;
    return {id: item.id, name: item.name, how};
  });
}

export const provenTools = (tasks, checksPassed, known) =>
  toolStates(tasks, checksPassed, known).filter(({how}) => how === 'service' || how === 'cli');

// Guided Standard AI Bundle defaults and step-structured setup/rollback helpers, derived directly
// from `recipes` above so there is a single source of truth for tool metadata, paths and checks.
export const defaultGuidedBundleIds = recipes
  .filter(item => item.role === 'default mobile assistant')
  .map(item => item.id);

export function guidedBundleSelection(selectedIds = defaultGuidedBundleIds) {
  const raw = Array.isArray(selectedIds)
    ? selectedIds.map(item => typeof item === 'string' ? item : item?.id).filter(Boolean)
    : [];
  const chosen = recipes.filter(item => raw.includes(item.id));
  return chosen.length ? chosen : recipes.filter(item => defaultGuidedBundleIds.includes(item.id));
}

export function guidedBundleOptions(selectedIds = defaultGuidedBundleIds) {
  const active = new Set(guidedBundleSelection(selectedIds).map(item => item.id));
  return recipes.map(item => ({
    id: item.id,
    name: item.name,
    role: item.role,
    defaultSelected: defaultGuidedBundleIds.includes(item.id),
    selected: active.has(item.id),
    service: item.service ?? null,
    checks: [...item.checks],
    advisory: [...(item.advisory ?? [])],
    preserve: [...item.preserve],
    settings: [...item.settings],
  }));
}

function formatRestoreStamp(text) {
  const match = /^(\d{4}-\d\d-\d\d)T(\d\d:\d\d)/.exec(text ?? '');
  return match ? `${match[1]} ${match[2]} UTC` : 'unknown time';
}

export function restorePointScope(toolIds) {
  const spec = restoreTools(Array.isArray(toolIds) ? toolIds : []);
  const chosen = recipes.filter(item => spec.some(entry => entry.id === item.id));
  const names = chosen.map(item => item.name);
  const settings = [...new Set(chosen.flatMap(item => item.preserve?.length ? item.preserve : item.settings ?? []))];
  const services = chosen.map(item => item.service).filter(Boolean);
  return {
    tools: names,
    settings,
    services,
    summary: [
      names.length ? `Tools: ${names.join(', ')}` : 'Tools: saved server state',
      settings.length ? `Settings: ${settings.join(', ')}` : null,
      services.length ? `Services: ${services.join(', ')}` : 'Services: CLI tools and settings only',
    ].filter(Boolean).join(' · '),
  };
}

export function guidedBundleSummary(selectedIds = defaultGuidedBundleIds, {action = 'bundle', restorePoint} = {}) {
  const chosen = guidedBundleSelection(selectedIds);
  const ids = chosen.map(item => item.id);
  const names = chosen.map(item => item.name);
  const restoreSpec = restoreTools(ids);
  const scope = restorePointScope(ids);
  const hermes = chosen.find(item => item.id === 'hermes');
  const extras = chosen.filter(item => item.id !== 'hermes').map(item => item.name);
  const headline = hermes
    ? [`${hermes.name} (${hermes.role})`, extras.length ? extras.join(', ') : null].filter(Boolean).join(' + ')
    : names.join(', ');
  const serviceList = scope.services.length ? ` and verify ${scope.services.join(', ')}` : '';
  const installSummary = action === 'manage'
    ? `Checks versions and applies approved updates for ${names.join(', ')}${serviceList}.`
    : `Installs and configures ${names.join(', ')}${serviceList}.`;
  const restorePointSummary = restorePoint?.name
    ? `Pre-change restore point ${restorePoint.name} (${formatRestoreStamp(restorePoint.created_utc)}) is saved on this server before changes begin. Covers ${scope.settings.join(', ')}${scope.services.length ? ` and ${scope.services.join(', ')}` : ''}.`
    : `Saves a verified pre-change restore point on this server first (preserving ${scope.settings.join(', ')}${scope.services.length ? ` and ${scope.services.join(', ')}` : ''}), leaving SSH, network and firewall settings untouched.`;
  const approvalSummary = 'Sign-in, API keys, credentials, subscriptions and paid actions stay strictly operator-approved and are never read, printed or copied automatically.';
  const steps = [
    'Save a verified pre-change restore point before modifying settings or units.',
    action === 'manage'
      ? `Review and upgrade ${names.join(', ')} using official sources.`
      : `Install and configure ${names.join(', ')} using official sources.`,
    `Run each tool’s read-only checks${serviceList}.`,
  ];
  return {
    ids,
    tools: chosen,
    headline,
    installSummary,
    restorePointSummary,
    approvalSummary,
    steps,
    restoreSpec,
    scope,
  };
}

export function guidedBundleGoal(action = 'bundle', selectedIds = defaultGuidedBundleIds, extra = '', {restorePoint} = {}) {
  const mode = action === 'manage' ? 'manage' : 'bundle';
  const chosen = guidedBundleSelection(selectedIds);
  const names = chosen.map(item => item.name).join(', ');
  const scope = restorePointScope(chosen.map(item => item.id));
  const preferred = chosen.some(item => item.id === 'hermes') ? ' Configure Hermes as the default mobile assistant.' : '';
  const opening = mode === 'manage'
    ? `Review these tools already on this machine: ${names}.`
    : `Install and configure these selected tools on this machine: ${names}.`;
  const rpName = typeof restorePoint === 'string' ? restorePoint : restorePoint?.name;
  const rpWhen = typeof restorePoint === 'object' && restorePoint?.created_utc ? ` (${formatRestoreStamp(restorePoint.created_utc)})` : '';
  const step1 = rpName
    ? `Step 1 (Pre-change restore point): Verified restore point ${rpName}${rpWhen} was saved on this server before this change; keep it untouched. Preserve ${scope.settings.join(', ')}${scope.services.length ? ` and service units (${scope.services.join(', ')})` : ''}.`
    : `Step 1 (Pre-change restore point): Before installing, upgrading or editing any existing configuration or unit file, create a pre-change restore point preserving ${scope.settings.join(', ')}${scope.services.length ? ` and service units (${scope.services.join(', ')})` : ''}.`;
  const step2 = mode === 'manage'
    ? `Step 2 (Review and upgrade): Check current versions and health first, then propose any needed install, upgrade or configuration changes for operator approval before applying them. Preserve existing data and configuration. ${recipeApprovals}`
    : `Step 2 (Install and configure): Use the official installation instructions for each selected tool. Preserve existing data and configuration. ${recipeApprovals}`;
  const step3 = 'Step 3 (Verify checks and services): Run each selected tool’s read-only checks as its own command and verify every service unit is active. Advisory checks inform the report and never withdraw proof of a working install. If one tool fails, finish the others, then report each tool as working, rolled back, failed or not started with the reason.';
  const trimmed = typeof extra === 'string' ? extra.trim() : '';
  return `${opening}${preferred}\n${step1}\n${step2}\n${step3}\n\n${recipeGuidance(mode, chosen)}${trimmed ? `\n\nAdditional instructions: ${trimmed}` : ''}`;
}

export function taskDecisiveFailure(task, checksPassed) {
  if (!task?.verdict) return false;
  return recipes.some(item => {
    const running = serviceRunning(task, item);
    if (running === false) return true;
    if (item.service && running === undefined && (checkResult(task, `systemctl is-active ${item.service}`)?.exit_status ?? 0) !== 0) {
      return true;
    }
    const configChecks = item.checks.slice(1).filter(check => !item.advisory?.includes(check));
    return configChecks.some(check => (checkResult(task, check)?.exit_status ?? 0) !== 0);
  });
}

export function guidedStepStates({connected, hasTarget, problem, restorePoint, restoreSaving, restoreSkipped, task, session, action, health, checksPassed, finding}) {
  const connectStep = problem ? [problem.pill, problem.tone]
    : connected ? ['Connected', 'ok']
    : hasTarget ? ['Saved', '']
    : ['Waiting', 'warn'];
  const showRestore = ['bundle', 'manage', 'repair'].includes(action);
  const restoreStep = restoreSaving ? ['Saving…', 'rec']
    : restorePoint?.verified ? ['Saved · verified', 'ok']
    : restoreSkipped ? ['Skipped', 'warn']
    : ['Required', 'warn'];
  const applyStep = task?.verdict || task?.status === 'verifying' ? ['Finished', 'ok']
    : task?.status === 'paused' ? ['Paused', 'warn']
    : task && session ? ['In progress', 'rec']
    : ['To do', ''];
  const failedDecisive = taskDecisiveFailure(task, checksPassed);
  const degradedNow = showRestore && health?.kind === 'attention';
  const passed = Boolean(task?.verdict?.startsWith('Delivered (') && (!checksPassed || checksPassed(task)) && !finding && !failedDecisive && !degradedNow);
  const verifyStep = passed ? ['Passed', 'ok']
    : task?.verdict || degradedNow ? ['Review findings', 'warn']
    : task?.status === 'verifying' ? ['Checking', 'rec']
    : ['To do', ''];
  return {connect: connectStep, restorePoint: restoreStep, showRestore, apply: applyStep, verify: verifyStep, passed};
}

export function rollbackAssessment({task, session, health, pointsView, toolStatesList, boundPointName, rollbackFailure, checksPassed}) {
  const verified = (pointsView?.points ?? []).filter(point => point?.verified);
  const newestOf = list => [...list].sort((a, b) => String(b.created_utc ?? b.name ?? '').localeCompare(String(a.created_utc ?? a.name ?? '')))[0];
  const interruptedName = pointsView?.interrupted?.point;
  const boundPoint = boundPointName ? verified.find(point => point.name === boundPointName) : undefined;
  const point = (interruptedName ? verified.find(item => item.name === interruptedName) : undefined)
    ?? boundPoint
    ?? newestOf(verified.filter(item => !item.before_rollback))
    ?? newestOf(verified);
  const incompleteRollback = pointsView?.rollback?.verdict?.kind === 'incomplete';
  const failedRollback = Boolean(rollbackFailure || pointsView?.interrupted || incompleteRollback);
  const taskFailed = Boolean(task?.verdict && (!task.verdict.startsWith('Delivered (') || (checksPassed && !checksPassed(task)) || taskDecisiveFailure(task, checksPassed)));
  const taskStalled = Boolean(task && !task.verdict && task.status === 'paused');
  const failedTools = (toolStatesList ?? []).filter(tool => tool.how === 'failed');
  const degradedHealth = health?.kind === 'attention';
  const degraded = failedRollback || taskFailed || taskStalled || failedTools.length > 0 || degradedHealth;
  if (!degraded || (!point && !failedRollback)) return {show: false};
  const reason = pointsView?.interrupted
    ? 'A rollback was interrupted before finishing. Finish rolling back to restore a known state.'
    : rollbackFailure?.reason
      ? 'The last rollback did not complete cleanly. The server is not verified healthy.'
      : incompleteRollback
        ? 'The last rollback finished incomplete. Checks did not pass after restoring.'
        : taskFailed
          ? 'The latest bundle setup or upgrade finished with failed checks.'
          : taskStalled
            ? 'The bundle setup or upgrade paused before completing.'
            : degradedHealth && health?.problems?.length
              ? `Server health is degraded: ${health.problems.join('; ')}.`
              : failedTools.length
                ? `Verification failed for ${failedTools.map(tool => tool.name).join(', ')}.`
                : 'Server health checks require attention.';
  return {
    show: true,
    tone: failedRollback ? 'err' : 'warn',
    statusLabel: pointsView?.interrupted ? 'Rollback interrupted' : failedRollback ? 'Rollback failed' : 'Action recommended',
    reason,
    failureMessage: rollbackFailure?.reason ?? (incompleteRollback ? 'Previous rollback failed verification; do not treat this server as healthy.' : undefined),
    point,
    boundToRun: Boolean(point && boundPoint && point.name === boundPoint.name),
    scope: point ? restorePointScope(point.tools) : null,
    failedRollback,
    interrupted: Boolean(pointsView?.interrupted),
    needsSessionEnd: Boolean(session),
  };
}
