// The scripted model for scripts/check-m6-distros.mjs and scripts/check-m8-day2-fleet.mjs. It
// follows the page's recipes: the same checks, one command each, a repair limited to the tools
// whose checks failed, and settings backups taken and restored by the lab's stand-in.
import {listBackups, recipes, validBackupStamp} from '../www/ui/recipes.js';

const identify = 'cat /etc/os-release';
const checksFor = item => [...item.checks, ...(item.service ? [`systemctl is-active ${item.service}`] : [])];

// The next reply for a goal, given every earlier tool call as {name, arguments, result}.
export function distroReply(goal, calls, exec, done) {
  const ran = calls.filter(call => call.name === 'exec').map(call => ({command: call.arguments.command, exit: call.result?.content?.exit_status}));
  // The first command not among the last commands run, then done.
  const next = (commands, earlier = ran) => {
    const command = commands.find(command => !earlier.some(call => call.command === command));
    return command ? exec(command) : done;
  };
  if (goal.startsWith('Check this machine')) return next([identify, ...recipes.flatMap(checksFor), 'df -Pk /']);
  const checks = recipes.flatMap(checksFor);
  const listAfter = start => next([...checks, listBackups], ran.slice(start + 1));
  if (goal.startsWith('Back up the settings')) {
    const backup = 'farseed-lab-install --backup >/dev/null';
    const start = ran.findIndex(call => call.command === backup);
    if (start < 0) return next([identify, listBackups, backup]);
    return ran[start].exit === 0 ? listAfter(start) : done;
  }
  if (goal.startsWith('Restore the settings')) {
    const before = [identify, listBackups, ...checks];
    if (before.some(command => !ran.some(call => call.command === command))) return next(before);
    const listing = calls.find(call => call.name === 'exec' && call.arguments.command === listBackups)?.result?.content;
    const newest = listing?.exit_status === 0 ? listing.stdout.split(/\r?\n/).filter(validBackupStamp).sort().at(-1) : undefined;
    if (!newest) return done;
    const asked = calls.find(call => call.name === 'ask_operator');
    if (!asked) {
      return {tool: 'ask_operator', argumentsValue: {choices: ['Restore backup', 'Leave as is'],
        purpose: `Restore all tool settings from backup ${newest}? Current settings are backed up first.`}};
    }
    if (asked.result?.answer !== 'Restore backup') return done;
    const restore = `farseed-lab-install --restore ${newest}`;
    const start = ran.findIndex(call => call.command === restore);
    if (start < 0) return exec(restore);
    return ran[start].exit === 0 ? listAfter(start) : done;
  }
  if (goal.startsWith('Diagnose broken services or configuration')) {
    const diagnosis = [identify, ...recipes.flatMap(checksFor)];
    if (diagnosis.some(command => !ran.some(call => call.command === command))) return next(diagnosis);
    const failed = command => ran.find(call => call.command === command).exit !== 0;
    const broken = recipes.filter(item => checksFor(item).some(check => !item.advisory?.includes(check) && failed(check)));
    if (!broken.length) return done;
    const asked = calls.find(call => call.name === 'ask_operator');
    if (!asked) {
      const cause = item => failed(item.checks[0]) ? 'binary' : item.checks.slice(1).some(failed) ? 'settings' : 'service';
      // The page takes a question of at most 160 bytes.
      return {tool: 'ask_operator', argumentsValue: {choices: ['Approve repair', 'Leave as is'],
        purpose: `Back up, repair and restart only ${broken.map(item => `${item.name} (${cause(item)})`).join(' and ')}?`}};
    }
    if (asked.result?.answer !== 'Approve repair') return done;
    const repair = `farseed-lab-install --repair ${broken.map(item => item.id).join(' ')}`;
    const start = ran.findIndex(call => call.command === repair);
    return start < 0 ? exec(repair) : next(broken.flatMap(checksFor), ran.slice(start + 1));
  }
  const chosen = recipes.filter(item => goal.split('\n', 1)[0].includes(item.name));
  return next([identify, `farseed-lab-install ${chosen.map(item => item.id).join(' ')}`,
    ...chosen.filter(item => item.service).map(item => `systemctl enable --now ${item.service}`), ...chosen.flatMap(checksFor)]);
}
