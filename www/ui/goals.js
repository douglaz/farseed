import {recipeGuidance, recipes} from './recipes.js';

export const tools = recipes.map(({id, name}) => ({id, name}));

export const actions = {
  bundle: 'Install selected tools',
  manage: 'Manage Tools',
  repair: 'Diagnose & Repair',
  health: 'Check Health',
};

const withExtra = (text, extra) => `${text}${extra ? '\n\nAdditional instructions: ' + extra : ''}`;

export function goalText(action, selected, extra) {
  if (action === 'repair') {
    return 'Diagnose broken services or configuration after an update or edit. Inspect service state, recent logs and configuration with read-only commands first. Read /etc/os-release, then look for missing binaries (command -v, then ~/.local/bin), corrupted configuration and inactive or broken service units. Explain the cause and propose the smallest fix. Ask me to approve the exact change and any restart before applying either. If I approve, preserve a recoverable copy of any changed configuration, apply the fix, restart only the affected service and verify its health. Repair only the broken tools: leave healthy tools, user data and existing backups alone, and prefer restoring the newest valid backup over writing new settings. Report what was changed and what the checks found.\n\n' + recipeGuidance('repair', selected);
  }
  if (action === 'health') {
    return 'Check this machine’s health using only read-only commands. Inspect service status, recent errors, expected listeners and available disk space, and read /etc/os-release to name the distribution. Do not install, edit, restart, delete or write files as part of the checks. Name each tool with a missing binary, a failed config check or an inactive service. Report what passed, what needs attention and what could not be checked.\n\n' + recipeGuidance('health', selected);
  }
  const names = selected.map(tool => tool.name).join(', ');
  const preferred = selected.some(tool => tool.id === 'hermes') ? ' Configure Hermes as the default mobile assistant.' : '';
  const task = action === 'manage'
    ? `Review these tools already on this machine: ${names}. Check their versions and health first. Propose any needed install or configuration changes for my approval before applying them.`
    : `Install and configure these selected tools on this machine: ${names}.`;
  const guidance = recipeGuidance(action === 'manage' ? 'manage' : 'bundle', selected);
  return withExtra(`${task}${preferred} Use the official installation instructions for each tool. Preserve existing data and configuration. Ask me before any paid action, subscription, sign-in or credential use. Verify each selected tool with its own version or health check. If one tool fails, finish the others, then report each tool as working, rolled back, failed or not started with the reason.\n\n${guidance}`, extra);
}
