export const tools = [
  {id: 'hermes', name: 'Hermes'},
  {id: 'openclaw', name: 'OpenClaw'},
  {id: 'claude-code', name: 'Claude Code'},
  {id: 'codex', name: 'Codex'},
  {id: 'antigravity', name: 'Antigravity'},
];

export const actions = {
  bundle: 'Install selected tools',
  manage: 'Manage Tools',
  repair: 'Diagnose & Repair',
  health: 'Check Health',
};

export function goalText(action, selected, extra) {
  if (action === 'repair') {
    return 'Diagnose broken services or configuration after an update or edit. Inspect service state, recent logs and configuration with read-only commands first. Explain the cause and propose the smallest fix. Ask me to approve the exact change and any restart before applying either. If I approve, preserve a recoverable copy of any changed configuration, apply the fix, restart only the affected service and verify its health. Report what was changed and what the checks found.';
  }
  if (action === 'health') {
    return 'Check this machine’s health using only read-only commands. Inspect service status, recent errors, expected listeners and available disk space. Do not install, edit, restart, delete or write files as part of the checks. Report what passed, what needs attention and what could not be checked.';
  }
  const names = selected.map(tool => tool.name).join(', ');
  const preferred = selected.some(tool => tool.id === 'hermes') ? ' Configure Hermes as the default mobile assistant.' : '';
  const task = action === 'manage'
    ? `Review these tools already on this machine: ${names}. Check their versions and health first. Propose any needed install or configuration changes for my approval before applying them.`
    : `Install and configure these selected tools on this machine: ${names}.`;
  return `${task}${preferred} Use the official installation instructions for each tool. Preserve existing data and configuration. Ask me before any paid action, subscription, sign-in or credential use. Verify each selected tool with its own version or health check and report any incomplete setup.${extra ? '\n\nAdditional instructions: ' + extra : ''}`;
}
