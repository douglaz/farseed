// The Standard AI Bundle's install, configuration, upgrade and health recipes. Each recipe is plain
// data so the goal sent to the model, the machine page and the tests read the same facts.
// `checks` are the exact read-only commands whose successful output proves a tool is installed;
// `service` names the system unit whose verified running state proves a long-lived tool is up.
// `advisory` checks inform the report but can fail on a good install, so they never withdraw proof.
// `localBin` is a command its installer puts in the login user's ~/.local/bin; `npm` tools need Node.
// `settings` are the paths in the login user's home that a settings backup copies.
// `npmPackage` is the package an npm tool is installed from.
// `use` tells a person what the tool is and what it still needs, and `inT3` where in T3 Code it is
// ready or signed in. `start` is for people with a terminal: the command that connects it, what that
// does, and the command that opens it. They come from each tool's own help and T3 Code's own docs; a
// changed command changes here.

const recipeApprovals = 'Ask the operator before any sign-in, API key or credential entry, subscription or paid action; never read, print or copy secrets.';

export const recipes = [
  {
    id: 'hermes', name: 'Hermes', role: 'default mobile assistant',
    use: 'An AI assistant that runs on this server all the time. It needs its own AI connection before it can answer.',
    inT3: 'In T3 Code, start a thread and choose Hermes. It is already set up there.',
    start: ['hermes setup', 'to connect it to an AI', 'hermes'],
    docs: 'https://hermes-agent.nousresearch.com/docs/getting-started/installation',
    install: 'curl -fsSL https://raw.githubusercontent.com/NousResearch/hermes-agent/main/scripts/install.sh | bash',
    configure: 'Run its gateway as the login user with hermes gateway run --listen 127.0.0.1:8787 under the system unit hermes.service, enabled at boot; it listens on this server only, on port 8787. Use the absolute path to the login user’s hermes executable in ExecStart. Change settings with hermes config set; keys belong in ~/.hermes/.env only after operator approval.',
    upgrade: 'hermes update, then hermes config check and hermes config migrate if the check asks for it.',
    preserve: ['~/.hermes/config.yaml', '~/.hermes/.env', '~/.hermes/'], settings: ['~/.hermes/'],
    service: 'hermes.service', localBin: 'hermes',
    checks: ['hermes --version', 'hermes config check'],
  },
  {
    id: 'openclaw', name: 'OpenClaw', role: 'messaging gateway assistant',
    use: 'An AI assistant that runs on this server all the time. It needs its own AI sign-in or key before it can answer, and Farseed does not add it to T3 Code.',
    start: ['openclaw configure', 'to connect it to an AI', 'openclaw tui'],
    docs: 'https://docs.openclaw.ai/install',
    install: 'npm install -g openclaw@latest (Node 22.16 or newer; Node 24 recommended), then openclaw onboard', npm: true, npmPackage: 'openclaw',
    configure: 'Run its gateway as the login user with openclaw gateway run under the system unit openclaw.service, enabled at boot. Set gateway.mode to local, gateway.bind to loopback and gateway.port to 18789 in openclaw.json; it listens on this server only, on port 18789. Use the absolute path to the login user’s openclaw executable in ExecStart.',
    upgrade: 'npm install -g openclaw@latest, then openclaw config validate.',
    preserve: ['~/.openclaw/openclaw.json', '~/.openclaw/workspace/', '~/.openclaw/'], settings: ['~/.openclaw/'],
    service: 'openclaw.service',
    checks: ['openclaw --version', 'openclaw config validate'],
  },
  {
    id: 'claude-code', name: 'Claude Code', role: 'coding agent CLI',
    use: 'A helper that writes and changes software. It needs your own Anthropic account.',
    inT3: 'In T3 Code, open Settings, Providers, Claude, and choose Sign in.',
    start: ['claude auth login', 'to sign in', 'claude'],
    docs: 'https://docs.claude.com/en/docs/claude-code/setup',
    install: 'curl -fsSL https://claude.ai/install.sh | bash',
    configure: 'Install for the login user; leave sign-in to the operator.',
    upgrade: 'claude update, then claude doctor.',
    preserve: ['~/.claude/', '~/.claude.json'], settings: ['~/.claude/', '~/.claude.json'],
    checks: ['claude --version', 'claude doctor'], advisory: ['claude doctor'], localBin: 'claude',
  },
  {
    id: 'codex', name: 'Codex', role: 'coding agent CLI',
    use: 'A helper that writes and changes software. It needs your own OpenAI account.',
    inT3: 'In T3 Code, open Settings, Providers, Codex, and choose Sign in.',
    start: ['codex login --device-auth', 'to sign in', 'codex'],
    docs: 'https://developers.openai.com/codex/cli',
    install: 'npm install -g @openai/codex', npm: true, npmPackage: '@openai/codex',
    configure: 'Install for the login user; leave sign-in to the operator.',
    upgrade: 'npm install -g @openai/codex@latest, then codex --version.',
    preserve: ['~/.codex/config.toml', '~/.codex/'], settings: ['~/.codex/'],
    checks: ['codex --version'],
  },
  {
    id: 'antigravity', name: 'Antigravity', role: 'agent CLI, command agy',
    use: 'An AI helper for work on software. It needs your own account for it.',
    inT3: 'In T3 Code, open Settings, Providers, Antigravity, to turn it on and sign in.',
    start: ['agy login', 'to sign in', 'agy'],
    docs: 'https://antigravity.google/docs/cli/install',
    install: 'curl -fsSL https://antigravity.google/cli/install.sh | bash (installs agy to ~/.local/bin)',
    configure: 'Install for the login user; leave sign-in to the operator.',
    upgrade: 'Rerun the official installer, then agy --version.',
    preserve: ['~/.antigravity/', '~/.config/Antigravity/'], settings: ['~/.antigravity/', '~/.config/Antigravity/'],
    checks: ['agy --version'], localBin: 'agy',
  },
  {
    id: 't3code', name: 'T3 Code', role: 'the app you talk to your agents in',
    use: 'The app in which you talk to the agents on this server, from your phone or a computer. It needs a free T3 account.',
    docs: 'https://github.com/pingdotgg/t3code/tree/main/docs',
    install: 'curl -fsSL https://t3.codes/install.sh | bash',
    configure: 'Run its server as the login user with t3 __service-launcher under the system unit t3code.service, enabled at boot, with T3CODE_HOST=127.0.0.1, T3CODE_HOME set to the login user’s ~/.t3 and T3_BOOT_SERVICE_UNIT=t3code.service in the unit; it listens on this server only, on port 3773. Use the absolute path to the login user’s t3 executable in ExecStart. It looks for agents only when it starts: restart t3code.service after another agent was added. Do not run t3 serve, t3 pair or t3 connect, and never print their links or codes: the operator connects it in Farseed.',
    upgrade: 't3 update --yes, then restart t3code.service.',
    preserve: ['~/.t3/userdata/', '~/.t3/service.env'], settings: ['~/.t3/userdata/', '~/.t3/service.env'],
    service: 't3code.service', localBin: 't3',
    checks: ['t3 --version'],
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
// login user, an absolute or home-relative path to the binary, and stderr folded into stdout. The
// standard setup's own steps put a time limit before the same command.
function matchesCheck(command, check) {
  if (typeof command !== 'string') return false;
  const [binary, ...rest] = check.split(' ');
  const escaped = rest.map(word => word.replace(/[.*+?^${}()|[\]\\-]/g, '\\$&')).join(' ');
  return new RegExp(`^(?:sudo (?:-[nH] )*-u [A-Za-z0-9_][A-Za-z0-9_-]* (?:-[nH] )*)?(?:timeout \\d+ )?(?:(?:~|/)[A-Za-z0-9._/-]*/)?${binary} ${escaped}(?: 2>&1)?$`)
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
  if (unsupportedTools(task).some(tool => tool.id === item.id)) return 'unsupported';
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
// 'unsupported' when the standard setup found that this server cannot run the tool,
// or undefined: a tool that was never proven may simply not be installed. `tasks` are newest first.
// `known` holds each tool's `how` from tasks older than these, which the report no longer carries.
export function toolStates(tasks, checksPassed, known = {}) {
  return recipes.map(item => {
    const evidence = tasks.map(task => taskEvidence(task, item, checksPassed)).filter(found => found !== undefined);
    const earlier = Object.hasOwn(known, item.id) ? known[item.id] : undefined;
    const last = evidence.find(Boolean) ?? earlier;
    const how = evidence[0] === false && last && last !== 'unsupported' ? 'failed' : last;
    return {id: item.id, name: item.name, how};
  });
}

export const provenTools = (tasks, checksPassed, known) =>
  toolStates(tasks, checksPassed, known).filter(({how}) => how === 'service' || how === 'cli');

// Guided Standard AI Bundle setup and its one-tap rollback, read from `recipes` above so tool
// names, paths and checks have one source.
export const defaultGuidedBundleIds = ['hermes', 't3code'];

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

// A restore point's creation time as the server recorded it, `YYYY-MM-DDTHH:MM:SSZ`, to the second.
export function restoreStamp(text) {
  const match = /^(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)Z$/.exec(typeof text === 'string' ? text : '');
  return match ? `${match[1]} ${match[2]} UTC` : undefined;
}

// What a restore point covering these tools archives and puts back. The paths are the recipe
// `preserve` paths, which are exactly what the fixed snapshot step archives.
export function restorePointScope(toolIds) {
  const ids = Array.isArray(toolIds) ? toolIds : [];
  const chosen = recipes.filter(item => ids.includes(item.id));
  return {
    ids: chosen.map(item => item.id),
    tools: chosen.map(item => item.name),
    settings: [...new Set(chosen.flatMap(item => item.preserve))],
    services: chosen.map(item => item.service).filter(Boolean),
    commands: chosen.map(item => item.localBin).filter(Boolean),
    npm: chosen.filter(item => item.npmPackage).map(item => ({name: item.name, package: item.npmPackage})),
  };
}

// What a rollback to such a point restores, what it leaves in place, and what "verified" means.
export function rollbackScopeText(scope) {
  const restores = [
    scope.settings.length && `Settings put back as saved: ${scope.settings.join(', ')}. Any of these that did not exist then are moved aside.`,
    scope.services.length && `Service units put back with their saved on/off state: ${scope.services.join(', ')}.`,
    scope.commands.length && `Commands in ~/.local/bin put back as saved: ${scope.commands.join(', ')}.`,
    scope.npm.length && `npm tools return to the version recorded when the point was saved: ${scope.npm.map(item => item.package).join(', ')}.`,
  ].filter(Boolean);
  const leaves = `Not reversed: ${scope.npm.length
    ? `an npm tool that was not installed when the point was saved stays installed (${scope.npm.map(item => item.name).join(', ')}), and `
    : ''}files an installer wrote outside these paths stay.`;
  return {
    restores,
    leaves,
    verifiedMeans: 'Rolled back · verified means the covered settings and service units are back and the required checks passed: those that are not advisory and passed when the point was saved. Other checks can still fail. It is not a complete reversal of a fresh install.',
  };
}

// The credential scope of a snapshot, told before it is approved.
export function snapshotDisclosure(scope) {
  const env = scope.settings.filter(path => path.endsWith('/.env'));
  return `The restore point copies ${scope.settings.join(', ')} as they are now, including any sign-in tokens, API keys and .env files kept there${
    env.length ? ` (such as ${env.join(', ')})` : ''}. A file that a running tool changes during the copy is saved as it was read, and one that it removes may be missing. The copy stays on this server in ~/.farseed/restore-points/ and is never sent to this phone, the AI or anyone else.`;
}

export const snapshotConsent = 'I agree to save this copy on the server, including any keys and credential files kept in these folders.';

export function guidedBundleSummary(selectedIds = defaultGuidedBundleIds, {action = 'bundle', proven = [], standard = false} = {}) {
  const chosen = guidedBundleSelection(selectedIds);
  const ids = chosen.map(item => item.id);
  const names = chosen.map(item => item.name);
  // The snapshot covers what this server already runs and what this run changes.
  const scope = restorePointScope([...new Set([...proven, ...ids])]);
  const hermes = chosen.find(item => item.id === 'hermes');
  const extras = chosen.filter(item => item.id !== 'hermes').map(item => item.name);
  const headline = hermes
    ? [`${hermes.name} (${hermes.role})`, extras.length ? extras.join(', ') : null].filter(Boolean).join(' + ')
    : names.join(', ');
  const units = chosen.map(item => item.service).filter(Boolean);
  const serviceList = units.length ? ` and verify ${units.join(', ')}` : '';
  const installSummary = action === 'manage'
    ? `Checks versions and applies approved updates for ${names.join(', ')}${serviceList}.`
    : `Installs and configures ${names.join(', ')}${serviceList}.`;
  const restorePointSummary = `Before any change, a verified restore point covering ${scope.tools.join(', ')} is saved on this server. ` +
    'Rolling back to it later puts the covered settings, service units and saved commands back and returns npm tools to their recorded versions. ' +
    'It does not uninstall an npm tool that was new, or remove files written outside those paths. SSH, network and firewall settings are not touched.';
  const approvalSummary = standard
    ? 'Farseed runs its own fixed steps. The standard setup needs no AI credit: an AI takes part only if a step fails and you ask for it. Signing in to a tool or giving it an API key is yours to do later.'
    : 'Signing in, entering API keys or other credentials, subscriptions and paid actions each wait for your separate approval during setup. The AI is told not to read, print or copy secrets.';
  // Said before the setup is approved, and again before T3 Code is connected.
  const connectionSummary = ids.includes('t3code')
    ? 'T3 Code reaches out through T3’s own service, and no port of this server is opened for it. It is connected only when you do that yourself after the setup.' : '';
  const steps = [
    'Save a verified pre-change restore point before modifying settings or units.',
    action === 'manage'
      ? `Review and upgrade ${names.join(', ')} using official sources.`
      : `Install and configure ${names.join(', ')} using official sources.`,
    `Run every check of each selected tool${serviceList}.`,
  ];
  return {
    ids,
    tools: chosen,
    headline,
    installSummary,
    restorePointSummary,
    snapshotDisclosure: snapshotDisclosure(scope),
    approvalSummary,
    connectionSummary,
    steps,
    restoreSpec: restoreTools(scope.ids),
    scope,
    rollback: rollbackScopeText(scope),
  };
}

// The standard setup's fixed steps: the template they run under, and the tools they set up.
export const standardSetup = 'standard-bundle@1';
export const standardOptions = ids => Object.fromEntries(ids.map(id => [id, true]));
// The same fixed steps with nothing to install: Hermes gets an AI key that the AI credit pays.
export const hermesKeyOption = 'hermes-ai-key';
export const hermesKeyGoal = 'Give Hermes its own AI key, paid from the AI credit.';
export const givesHermesKey = task => task?.template === standardSetup && task.goal === hermesKeyGoal;
// T3 Code's own addresses, from its install guide. The apps are the same T3 account's way in.
export const t3Apps = [
  ['Open T3 Code', 'https://app.t3.codes'],
  ['Android app', 'https://play.google.com/store/apps/details?id=com.t3tools.t3code'],
  ['iPhone app', 'https://apps.apple.com/us/app/t3-code-remote-claude-more/id6787819824'],
];

const guidedStep1 = 'Step 1 (Pre-change restore point):';
const guidedOpenings = {
  bundle: 'Install and configure these selected tools on this machine: ',
  manage: 'Review these tools already on this machine: ',
};

export function guidedBundleGoal(action = 'bundle', selectedIds = defaultGuidedBundleIds, extra = '', {restorePoint, standard} = {}) {
  const mode = action === 'manage' ? 'manage' : 'bundle';
  const chosen = guidedBundleSelection(selectedIds);
  const names = chosen.map(item => item.name).join(', ');
  const scope = restorePointScope(chosen.map(item => item.id));
  const preferred = chosen.some(item => item.id === 'hermes') ? ' Configure Hermes as the default mobile assistant.' : '';
  const opening = `${guidedOpenings[mode]}${names}.`;
  const rpName = typeof restorePoint === 'string' ? restorePoint : restorePoint?.name;
  const rpWhen = typeof restorePoint === 'object' ? restoreStamp(restorePoint?.created_utc) : undefined;
  const preserve = `${scope.settings.join(', ')}${scope.services.length ? ` and service units (${scope.services.join(', ')})` : ''}`;
  const step1 = rpName
    ? `${guidedStep1} Verified restore point ${rpName}${rpWhen ? ` (${rpWhen})` : ''} was saved on this server before this change; keep it untouched. Preserve ${preserve}.`
    : `${guidedStep1} Before installing, upgrading or editing any existing configuration or unit file, create a pre-change restore point preserving ${preserve}.`;
  if (standard) {
    return `${opening}\n${step1}\nStep 2 (Fixed steps): Farseed installs each tool from its official source, writes its settings and service, and starts it. No AI takes part unless a step fails and you ask for it.\nStep 3 (Verify checks and services): Every check of each tool runs, and every service must be active.`;
  }
  const step2 = mode === 'manage'
    ? `Step 2 (Review and upgrade): Check current versions and health first, then propose any needed install, upgrade or configuration changes for operator approval before applying them. Preserve existing data and configuration. ${recipeApprovals}`
    : `Step 2 (Install and configure): Use the official installation instructions for each selected tool. Preserve existing data and configuration. ${recipeApprovals}`;
  const step3 = 'Step 3 (Verify checks and services): Run every check of each selected tool as its own command, including its version check, and verify every service unit is active. Advisory checks inform the report and never withdraw proof of a working install. If one tool fails, finish the others, then report each tool as working, rolled back, failed or not started with the reason.';
  const trimmed = typeof extra === 'string' ? extra.trim() : '';
  return `${opening}${preferred}\n${step1}\n${step2}\n${step3}\n\n${recipeGuidance(mode, chosen)}${trimmed ? `\n\nAdditional instructions: ${trimmed}` : ''}`;
}

// A guided goal names its tools in its first sentence and its bound restore point in Step 1, so
// work reopened after a lock, or a finished task, still says which point belongs to it.
export const isGuidedGoal = text => typeof text === 'string' && text.includes(`\n${guidedStep1} `);
export function guidedGoalPoint(text) {
  if (!isGuidedGoal(text)) return undefined;
  return /\nStep 1 \(Pre-change restore point\): Verified restore point ([A-Za-z0-9][A-Za-z0-9._-]*) /.exec(text)?.[1];
}
export function guidedGoalMode(text) {
  return typeof text === 'string' && text.startsWith(guidedOpenings.manage) ? 'manage' : 'bundle';
}
export function guidedGoalTools(text) {
  if (!isGuidedGoal(text)) return [];
  const opening = guidedOpenings[guidedGoalMode(text)];
  if (!text.startsWith(opening)) return [];
  const names = text.slice(opening.length, text.indexOf('.', opening.length)).split(', ');
  return recipes.filter(item => names.includes(item.name)).map(item => item.id);
}

// Every non-advisory check and the service of one tool: what failed and what has no result.
function toolCheckResults(task, item) {
  const failed = [];
  const missing = [];
  for (const check of item.checks.filter(check => !item.advisory?.includes(check))) {
    const result = checkResult(task, check);
    if (!result) missing.push(check);
    else if (result.exit_status !== 0) failed.push(check);
    // A version check proves an install only by printing a version.
    else if (check === item.checks[0] && !versionOutput.test(result.stdout ?? '')) missing.push(check);
  }
  if (item.service) {
    const running = serviceRunning(task, item);
    const unit = `systemctl is-active ${item.service}`;
    if (running === false) failed.push(unit);
    else if (running !== true) {
      const result = checkResult(task, unit);
      if (!result) missing.push(unit);
      else if (result.exit_status !== 0) failed.push(unit);
    }
  }
  return {failed, missing};
}

// The tools the standard setup found it cannot run on this server, each {id, name, reason}.
export const unsupportedTools = task => task?.standard_setup?.unsupported ?? [];
export const unsupportedText = tool => `${tool.name} is not supported on this server: ${tool.reason}. It was left out; the other tools do not need it.`;

// What a plain delivery stands for, in words for a person.
export const checkedText = verdict => verdict === 'Delivered (service and TCP checks only)'
  ? 'Farseed checked on the server that the approved services run and that only the approved TCP ports are open. It did not try a sign-in, an AI answer or a restart of the server.' : '';

// What a finished task's evidence says. `kind` is 'none' (not finished), 'failed', 'unconfirmed'
// (a guided run without a result for one of its tools' checks), 'unavailable' (the report holds no
// command or delivery evidence, such as a task summary) or 'passed'. A guided run requires a
// passing result for every non-advisory check and service of each tool it selected. Other runs
// keep the earlier rule: a tool whose version check failed and that was never proven is absent,
// while any failing check of a tool that is present is a failure.
export function taskVerification(task, checksPassed) {
  if (!task?.verdict) return {kind: 'none', guided: false, failedChecks: [], missingChecks: []};
  const guided = isGuidedGoal(task.goal);
  const delivered = task.verdict.startsWith('Delivered (');
  const reads = !Array.isArray(task.read_plan) || !Array.isArray(task.verification) || !task.read_plan.length ||
    task.read_plan.length !== task.verification.length ? 'unavailable' : !checksPassed || checksPassed(task) ? 'passed' : 'failed';
  const commands = !task.summary && Array.isArray(task.completed);
  const failedChecks = [];
  const missingChecks = [];
  if (commands) {
    // A tool that cannot run on this server is named as that on the result, never as working.
    const unsupported = unsupportedTools(task).map(tool => tool.id);
    const selected = guided ? guidedGoalTools(task.goal).filter(id => !unsupported.includes(id)) : [];
    for (const item of recipes) {
      const {failed, missing} = toolCheckResults(task, item);
      if (selected.includes(item.id)) {
        failedChecks.push(...failed);
        missingChecks.push(...missing);
        continue;
      }
      const versionResult = checkResult(task, item.checks[0]);
      const present = versionResult?.exit_status === 0 || serviceRunning(task, item) === true;
      failedChecks.push(...failed.filter(check => present || check.startsWith('systemctl ') || serviceRunning(task, item) === false));
    }
  }
  const kind = !delivered || failedChecks.length || reads === 'failed' ? 'failed'
    : !commands || reads === 'unavailable' ? 'unavailable'
      : missingChecks.length ? (guided ? 'unconfirmed' : 'passed')
        : 'passed';
  return {kind, guided, delivered, reads, failedChecks: [...new Set(failedChecks)], missingChecks: guided ? [...new Set(missingChecks)] : []};
}

// Work that only waits for the person's own decision has not failed: its requirements, an AI key or
// a question is on the screen.
export const awaitsDecision = (task, session) => Boolean(task && !task.verdict && !['complete', 'abandoned'].includes(task.status) &&
  (session?.pending_requirements || (['request_ai_key', 'ask_operator'].includes(task.proposal?.tool?.name) && !task.pending && !task.ai_key_approved)));

// The four progress rows of the work screen. `restore` is {saving, point, skipped}.
export function guidedStepStates({connected, hasTarget, problem, showRestore, restore = {}, task, session, degradedApplies, health, checksPassed, finding, verification}) {
  const connectStep = problem ? [problem.pill, problem.tone]
    : connected ? ['Connected', 'ok']
    : hasTarget ? ['Saved', '']
    : ['Waiting', 'warn'];
  const restoreStep = restore.saving ? ['Saving…', 'rec']
    : restore.point ? ['Saved · verified', 'ok']
    : restore.skipped ? ['Skipped', 'warn']
    : ['Required', 'warn'];
  const applyStep = task?.verdict || task?.status === 'verifying' ? ['Finished', 'ok']
    : awaitsDecision(task, session) ? ['Needs your decision', 'warn']
    : task?.status === 'paused' ? ['Paused', 'warn']
    : task && session ? ['In progress', 'rec']
    : ['To do', ''];
  const check = verification ?? taskVerification(task, checksPassed);
  const degradedNow = Boolean(degradedApplies && health?.kind === 'attention');
  const delivered = Boolean(task?.verdict?.startsWith('Delivered ('));
  const readsPassed = !checksPassed || checksPassed(task);
  const passed = Boolean(delivered && readsPassed && !finding && !degradedNow && (check.guided ? check.kind === 'passed' : check.kind !== 'failed'));
  // A delivered task whose report carries no check results is not a failed one.
  const verifyStep = passed ? ['Passed', 'ok']
    : delivered && !degradedNow && !finding && check.kind === 'unavailable' ? ['Checks not recorded', 'warn']
    : task?.verdict || degradedNow ? ['Review findings', 'warn']
    : task?.status === 'verifying' ? ['Checking', 'rec']
    : ['To do', ''];
  return {connect: connectStep, restorePoint: restoreStep, showRestore: Boolean(showRestore), apply: applyStep, verify: verifyStep, passed};
}

const rollbackLabels = {
  pending: ['Rolling back…', 'rec'],
  verified: ['Rolled back · verified', 'ok'],
  partial: ['Rollback partial', 'warn'],
  incomplete: ['Rollback incomplete', 'err'],
  unknown: ['Rollback result unknown', 'warn'],
  interrupted: ['Rollback interrupted', 'err'],
  recommend: ['Action recommended', 'warn'],
  offer: ['Optional', ''],
};
const rollbackTexts = {
  pending: 'Checking what the last step did on the server…',
  interrupted: 'A rollback was interrupted before it finished. Finish it to leave the server in a known state.',
};
// What the journal keeps of a rollback that ran. A check is required when it is not advisory and
// passed when the point was saved, so only a check that is not advisory can have failed then too.
export function journaledRollback({name, verdict, checks, npm}) {
  const bad = (checks ?? []).filter(check => check && !check.passed);
  const advisory = check => recipes.find(tool => tool.id === check.tool)?.advisory?.includes(check.command);
  const named = keep => bad.filter(keep).map(check => check.command).join(', ');
  const required = named(check => check.required);
  const others = named(check => !check.required);
  const stillFailing = named(check => !check.required && !advisory(check));
  const advised = named(check => !check.required && advisory(check));
  const missing = (npm ?? []).filter(item => item?.installed === false).map(item => `${item.package}@${item.version}`);
  const kind = verdict?.kind;
  const state = !['verified', 'partial', 'incomplete'].includes(kind) ? 'unknown' : required || kind === 'incomplete' ? 'incomplete' : missing.length ? 'partial' : kind;
  const text = {
    unknown: ['The rollback’s result is unknown.'],
    incomplete: ['The rollback finished incomplete.', required && `These checks failed: ${required}.`,
      missing.length && `npm could not reinstall ${missing.join(', ')}.`, others && `Checks that failed but were not required: ${others}.`,
      verdict?.reverted ? 'The server was put back as it was before the rollback.' : verdict?.reverted === false && 'The server could not be put back as it was.'],
    // A result that names no version still says that one is missing.
    partial: [`The saved files and services are back and checked, but npm could not reinstall ${missing.join(', ') || 'a recorded tool version'}.`],
    verified: [others ? 'The saved files and services are back as they were when this point was saved, and the required checks passed.'
      : 'The saved files are back, the services are in their saved state and the tools’ checks pass.'],
  }[state];
  if (['verified', 'partial'].includes(state)) text.push(stillFailing && `These checks already failed then and still fail: ${stillFailing}.`,
    advised && `Advisory checks that failed: ${advised}.`);
  return {state, point: name, text: text.filter(Boolean).join(' ')};
}

// What the vault recorded of this server's rollbacks: the open one, an interruption, or the last
// result. An attempt that changed nothing is told where it was approved, never here. A mark belongs
// to just one journal position.
export function rollbackState(view, fresh = true, handled) {
  const open = view?.unsettled_rollback;
  const interrupted = view?.interrupted;
  const recorded = view?.rollback && journaledRollback(view.rollback);
  const result = recorded?.state === 'verified' && view.answered ? undefined : recorded;
  const warning = result && result.state !== 'verified';
  const marked = warning && handled && handled === view.rollback_at;
  const current = open ? {state: 'pending', point: open} : interrupted ? {state: 'interrupted', point: interrupted.point}
    : marked ? undefined : result;
  if (!current) return;
  const {state, point} = current;
  const [label, tone] = rollbackLabels[state];
  const blocked = open || interrupted;
  const wait = view.unsettled ? 'Waiting for the last step to finish.' : view.relist ? 'Waiting for the restore point list to refresh.' : undefined;
  const text = [current.text ?? rollbackTexts[state],
    warning && !marked && (blocked ? `Last recorded result — ${result.text}`
      : wait || 'Fix the problem with the usual actions or roll back again, then mark this result as handled.')].filter(Boolean).join(' ');
  return {state, point, label, tone, text, mark: warning && !marked && !blocked && !wait && fresh ? view.rollback_at : undefined};
}
const offered = ['recommend', 'offer', 'interrupted', 'incomplete', 'unknown'];

// The one-tap rollback card. `rollback` is the server's `rollbackState`. Every rollback names a
// recorded point: the latest rollback's own point, or the point the run's guided goal is bound to.
// No other point is ever offered in its place.
export function rollbackAssessment({task, session, pointsView, readingPoints, rollback, health, checksPassed}) {
  const goal = session?.goal?.text ?? task?.goal;
  const boundName = guidedGoalPoint(goal);
  const loaded = Boolean(pointsView) && pointsView.known !== false;
  const verified = (pointsView?.points ?? []).filter(point => point?.verified);
  // A warning from before this run stays beside the run's own rollback and never replaces it.
  const earlier = ['partial', 'incomplete', 'unknown'].includes(rollback?.state) && pointsView?.answered ? rollback : undefined;
  let reason;
  // A run that only stopped can go on: its rollback is offered. A failed check or rollback recommends one.
  let stopped = false;
  if ((!rollback || earlier) && boundName) {
    const check = taskVerification(task, checksPassed);
    const what = guidedGoalMode(goal) === 'manage' ? 'The tool upgrade' : 'The Standard AI Bundle setup';
    if (task && !task.verdict && task.status === 'paused' && !awaitsDecision(task, session)) {
      const {failed, failed_check: checkFailed, step} = task.standard_setup ?? {};
      stopped = !earlier && !checkFailed;
      reason = `${what} ${failed ? `stopped: \u201c${step}\u201d failed` : 'paused before it finished'}.${stopped ? ' You can finish it, or go back to the restore point saved before it.' : ''}`;
    } else if (check.kind === 'failed') {
      reason = check.failedChecks.length ? `${what} finished, but these checks failed: ${check.failedChecks.join(', ')}.`
        : `${what} finished with findings (${task.verdict}).`;
    } else if (check.kind === 'unconfirmed') reason = `${what} finished, but these checks reported no result: ${check.missingChecks.join(', ')}.`;
    else if (task?.verdict && health?.kind === 'attention') {
      reason = `Server health needs attention: ${health.problems?.length ? health.problems.join('; ') : 'a service is not running'}.`;
    }
  }
  if (!rollback && !reason) return {show: false};
  const own = Boolean(reason);
  if (own && earlier) reason += ` Last recorded result — ${earlier.text}`;
  const state = own ? stopped ? 'offer' : 'recommend' : rollback.state;
  const name = own ? boundName : rollback.point;
  const point = name ? verified.find(item => item.name === name) : undefined;
  const stamp = restoreStamp(point?.created_utc);
  const unavailable = offered.includes(state) && !point
    ? (!loaded ? readingPoints ? 'Reading this server’s restore points…' : 'This server’s restore points could not be read.'
      : `Restore point ${name ?? 'for this run'} is not on this server as a point this phone saved and verified, so one-tap rollback is not available. Use Fix a problem instead.`)
    : undefined;
  const action = offered.includes(state) && point ? {
    name: point.name,
    label: state === 'interrupted' || pointsView?.interrupted ? 'Finish interrupted rollback' : `${own ? 'Roll back' : 'Retry rollback'} to ${stamp ?? point.name}`,
  } : undefined;
  const [statusLabel, tone] = rollbackLabels[state];
  return {
    show: true,
    state,
    statusLabel,
    tone,
    reason: reason ?? rollback.text,
    mark: rollback?.mark,
    pointName: name,
    point,
    stamp,
    boundToRun: Boolean(boundName && name === boundName),
    scope: point ? restorePointScope(point.tools) : undefined,
    unavailable,
    action,
    needsSessionEnd: Boolean(session && action),
  };
}
