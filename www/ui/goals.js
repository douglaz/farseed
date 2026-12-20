import {backupHome, listBackups, recipeGuidance, recipes} from './recipes.js';

export const tools = recipes.map(({id, name}) => ({id, name}));

export const actions = {
  bundle: 'Install selected tools',
  manage: 'Manage Tools',
  repair: 'Diagnose & Repair',
  health: 'Check Health',
  backup: 'Back Up Settings',
  restore: 'Restore Settings',
};

// How each Day-2 goal begins, so a saved session's goal names its action again after a reload.
const openings = {
  bundle: 'Install and configure these selected tools',
  repair: 'Diagnose broken services or configuration',
  health: 'Check this machine’s health',
  manage: 'Review these tools already on this machine',
  backup: 'Back up the settings of the AI tools',
  restore: 'Restore the settings of the AI tools',
};

export const goalAction = text => Object.keys(openings).find(action => typeof text === 'string' && text.startsWith(openings[action]));

const withExtra = (text, extra) => `${text}${extra ? '\n\nAdditional instructions: ' + extra : ''}`;

export function goalText(action, selected, extra) {
  // What the user asked for in the chat, as they wrote it: shown in an editable box before Start.
  if (action === 'request') return extra;
  if (action === 'repair') {
    // `selected` holds the tools verified on this server: the bundle's recipes join only for them,
    // so a server without the bundle gets a plan for what it runs, not for the bundle.
    const bundle = selected.length ? `\n\nThis server also has these Standard AI Bundle tools. If one of them is broken, check whether its binary is missing (command -v, then ~/.local/bin) and prefer restoring its newest valid backup over writing new settings.\n${recipeGuidance('repair', selected)}` : '';
    return 'Diagnose broken services or configuration on this server. Start from what it runs, with read-only commands first: read /etc/os-release, then list failed units with systemctl --failed, read recent errors with journalctl -p err -b --no-pager -n 100, list listening ports with ss -ltnp and check free space with df -h. Find what is broken and explain the cause. Propose the smallest fix. Ask me to approve the exact change and any restart before applying either. If I approve, preserve a recoverable copy of any changed configuration, apply the fix, restart only the affected service and verify its health. When you propose requirements, declare the services and listening ports the repaired service runs, so the completion checks look for them. If the disk is full, name what fills it and ask me before deleting anything. Leave healthy services, user data and existing backups alone. Report what was changed and what the checks found.' + bundle;
  }
  if (action === 'health') {
    return 'Check this machine’s health using only read-only commands. Inspect service status, recent errors, expected listeners and available disk space, and read /etc/os-release to name the distribution. Do not install, edit, restart, delete or write files as part of the checks. Name each tool with a missing binary, a failed config check or an inactive service. Report what passed, what needs attention and what could not be checked.\n\n' + recipeGuidance('health', selected);
  }
  if (action === 'backup') {
    return `${openings.backup} on this machine, so they can be put back after a risky change. First run the read-only listing command below and record its result. Work as the login user and change nothing else: do not install, edit, restart or delete anything. Make a new directory ${backupHome}/YYYYMMDDTHHMMSSZ, named for the current UTC time and readable by the login user only (umask 077). Copy every settings path listed below that exists into it with cp -a, keeping its path relative to the home directory. Keep every earlier backup. Never print the contents of a copied file and never copy them off this machine. Run each tool’s read-only checks, then run the listing again as its own command. Confirm it shows the new backup before reporting success. Report only the backup name and tool health.\n\nRun this exact listing before and after:\n${listBackups}\n\n` + recipeGuidance('backup', selected);
  }
  if (action === 'restore') {
    return `${openings.restore} on this machine from a backup taken earlier. Start with read-only commands only: run the listing command below for ${backupHome} and run each tool’s checks to see what fails now. If there is no backup, stop and say so. Ask me to approve the exact backup and the tools to restore before changing anything, proposing the newest backup whose name does not end in -before-restore unless I name another. If I approve, first copy the current settings in the same way into a new directory named for the current UTC time followed by -before-restore. Confirm that the copy finished completely before replacing any settings. Then copy the approved tools’ settings from the chosen backup over the current ones with cp -a, leaving newer files and every backup in place, restart only the restored tools’ services and verify each tool with its checks. If a restored tool fails its check, put its settings back from the backup taken just before, remove only paths added by this restore, and report the rollback. If any copy fails, stop and roll back the affected settings. Never print the contents of a settings file. Run the same listing again as its own command after the tool checks. Confirm a new -before-restore directory appeared, and report success only if it exists and the restored tools passed. Report the backup used, what was restored and what the checks found.\n\nRun this exact listing before and after:\n${listBackups}\n\n` + recipeGuidance('restore', selected);
  }
  const names = selected.map(tool => tool.name).join(', ');
  const preferred = selected.some(tool => tool.id === 'hermes') ? ' Configure Hermes as the default mobile assistant.' : '';
  const task = action === 'manage'
    ? `Review these tools already on this machine: ${names}. Check their versions and health first. Propose any needed install or configuration changes for my approval before applying them.`
    : `Install and configure these selected tools on this machine: ${names}.`;
  const guidance = recipeGuidance(action === 'manage' ? 'manage' : 'bundle', selected);
  return withExtra(`${task}${preferred} Use the official installation instructions for each tool. Preserve existing data and configuration. Ask me before any paid action, subscription, sign-in or credential use. Verify each selected tool with its own version or health check. If one tool fails, finish the others, then report each tool as working, rolled back, failed or not started with the reason.\n\n${guidance}`, extra);
}
