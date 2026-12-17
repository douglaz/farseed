// The Standard AI Bundle's install, configuration, upgrade and health recipes. Each recipe is plain
// data so the goal sent to the model, the machine page and the tests read the same facts.
// `checks` are the exact read-only commands whose successful output proves a tool is installed;
// `service` names the system unit whose verified running state proves a long-lived tool is up.

const recipeApprovals = 'Ask the operator before any sign-in, API key or credential entry, subscription or paid action; never read, print or copy secrets.';

export const recipes = [
  {
    id: 'hermes', name: 'Hermes', role: 'default mobile assistant',
    docs: 'https://hermes-agent.nousresearch.com/docs/getting-started/installation',
    install: 'curl -fsSL https://raw.githubusercontent.com/NousResearch/hermes-agent/main/scripts/install.sh | bash',
    configure: 'Run its gateway as the login user with hermes gateway run under the system unit hermes.service, enabled at boot. Use the absolute path to the login user’s hermes executable in ExecStart. Change settings with hermes config set; keys belong in ~/.hermes/.env only after operator approval.',
    upgrade: 'hermes update, then hermes config check and hermes config migrate if the check asks for it.',
    preserve: ['~/.hermes/config.yaml', '~/.hermes/.env', '~/.hermes/'],
    service: 'hermes.service',
    checks: ['hermes --version', 'hermes config check'],
  },
  {
    id: 'openclaw', name: 'OpenClaw', role: 'messaging gateway assistant',
    docs: 'https://docs.openclaw.ai/install',
    install: 'npm install -g openclaw@latest (Node 22.16 or newer; Node 24 recommended), then openclaw onboard',
    configure: 'Run its gateway as the login user with openclaw gateway run under the system unit openclaw.service, enabled at boot. Set gateway.mode to local and gateway.bind to loopback in openclaw.json. Use the absolute path to the login user’s openclaw executable in ExecStart.',
    upgrade: 'npm install -g openclaw@latest, then openclaw config validate.',
    preserve: ['~/.openclaw/openclaw.json', '~/.openclaw/workspace/', '~/.openclaw/'],
    service: 'openclaw.service',
    checks: ['openclaw --version', 'openclaw config validate'],
  },
  {
    id: 'claude-code', name: 'Claude Code', role: 'coding agent CLI',
    docs: 'https://docs.claude.com/en/docs/claude-code/setup',
    install: 'curl -fsSL https://claude.ai/install.sh | bash',
    configure: 'Install for the login user; leave sign-in to the operator.',
    upgrade: 'claude update, then claude doctor.',
    preserve: ['~/.claude/', '~/.claude.json'],
    checks: ['claude --version', 'claude doctor'],
  },
  {
    id: 'codex', name: 'Codex', role: 'coding agent CLI',
    docs: 'https://developers.openai.com/codex/cli',
    install: 'npm install -g @openai/codex',
    configure: 'Install for the login user; leave sign-in to the operator.',
    upgrade: 'npm install -g @openai/codex@latest, then codex --version.',
    preserve: ['~/.codex/config.toml', '~/.codex/'],
    checks: ['codex --version'],
  },
  {
    id: 'antigravity', name: 'Antigravity', role: 'agent CLI, command agy',
    docs: 'https://antigravity.google/docs/cli/install',
    install: 'curl -fsSL https://antigravity.google/cli/install.sh | bash (installs agy to ~/.local/bin)',
    configure: 'Install for the login user; leave sign-in to the operator.',
    upgrade: 'Rerun the official installer, then agy --version.',
    preserve: ['~/.antigravity/', '~/.config/Antigravity/'],
    checks: ['agy --version'],
  },
];

export const recipeFor = id => recipes.find(item => item.id === id);

const recipeBackup = 'Before editing any existing configuration, copy it to a timestamped backup next to it and keep that copy.';

function toolLines(selected, part) {
  return selected.map(tool => recipeFor(tool.id)).filter(Boolean).map(part)
    .map(line => `- ${line}`).join('\n');
}

const checksFor = item => [item.service && `systemctl is-active ${item.service}`, ...item.checks].filter(Boolean).join('; ');

// Recipe guidance appended to a goal; `selected` holds {id, name} entries from the bundle picker.
export function recipeGuidance(action, selected) {
  const chosen = selected.length ? selected : recipes;
  if (action === 'bundle') {
    return `Recipes (official sources):\n${toolLines(chosen, item =>
      `${item.name} (${item.role}): install with ${item.install}; ${item.configure} Preserve ${item.preserve.join(', ')}. Verify with ${checksFor(item)}. Docs: ${item.docs}`)}\n${recipeBackup} ${recipeApprovals}`;
  }
  if (action === 'manage') {
    return `Recipes (official sources):\n${toolLines(chosen, item =>
      `${item.name}: check with ${checksFor(item)}; upgrade with ${item.upgrade} Preserve ${item.preserve.join(', ')}.`)}\n${recipeBackup} ${recipeApprovals}`;
  }
  if (action === 'repair') {
    return `For Standard AI Bundle tools, compare against these recipes:\n${toolLines(recipes, item =>
      `${item.name}: ${item.service ? `unit ${item.service}; ` : ''}checks ${checksFor(item)}; data ${item.preserve.join(', ')}.`)}\n${recipeBackup} ${recipeApprovals}`;
  }
  if (action === 'health') {
    return `For Standard AI Bundle tools present on the machine, run only these read-only checks:\n${toolLines(recipes, item =>
      `${item.name}: ${checksFor(item)}`)}`;
  }
  return '';
}

const versionOutput = /\b\d+\.\d+(?:\.\d+)?\b/;

// A check command as the model may run it: the exact recipe command, optionally through an
// absolute or home-relative path to the binary and with stderr folded into stdout.
function matchesCheck(command, check) {
  if (typeof command !== 'string') return false;
  const [binary, ...rest] = check.split(' ');
  const escaped = rest.map(word => word.replace(/[.*+?^${}()|[\]\\-]/g, '\\$&')).join(' ');
  return new RegExp(`^(?:(?:~|/)[A-Za-z0-9._/-]*/)?${binary} ${escaped}(?: 2>&1)?$`).test(command.trim());
}

// A finished task can prove a running service or a CLI install, or withdraw prior proof.
// Only tasks whose delivery checks passed can prove an install;
// any finished task can disprove one.
function taskEvidence(task, item, checksPassed) {
  if (!task?.verdict) return undefined;
  const passed = checksPassed(task);
  let evidence;
  if (item.service && Array.isArray(task.read_plan)) {
    task.read_plan.forEach((read, index) => {
      if (read?.kind !== 'running' || ![item.id, item.service].includes(read.service?.name)) return;
      const observation = task.verification?.[index]?.observation;
      if (observation?.kind === 'running' && observation.value === false) evidence = false;
      else if (evidence === undefined && passed && observation?.kind === 'running' && observation.value === true) evidence = 'service';
    });
  }
  if (evidence !== undefined) return evidence;
  // The version check alone decides: a doctor check can fail before sign-in on a good install.
  for (const [, tool, outcome] of [...(task.completed ?? [])].reverse()) {
    if (tool?.name !== 'exec' || (tool.arguments?.machine !== undefined && tool.arguments.machine !== task.machine) ||
        !matchesCheck(tool.arguments?.command, item.checks[0])) continue;
    const content = outcome?.content;
    if (!Number.isInteger(content?.exit_status)) continue;
    if (content.exit_status !== 0) return false;
    if (versionOutput.test(content.stdout ?? '')) return passed ? 'cli' : undefined;
  }
  return undefined;
}

// Bundle tools proven installed by the newest finished task that holds evidence for each, as
// {id, name, how} with `how` 'service' or 'cli'. `tasks` are newest first.
export function provenTools(tasks, checksPassed) {
  const proven = [];
  for (const item of recipes) {
    for (const task of tasks) {
      const evidence = taskEvidence(task, item, checksPassed);
      if (evidence === undefined) continue;
      if (evidence) proven.push({id: item.id, name: item.name, how: evidence});
      break;
    }
  }
  return proven;
}
