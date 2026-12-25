import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import {recipes} from '../www/ui/recipes.js';

// The page's own rule for one command on one line: only what is known to be harmless is shown.
const boot = readFileSync(new URL('../www/boot.js', import.meta.url), 'utf8');
const context = vm.createContext({recipes, URL});
vm.runInContext(boot.slice(boot.indexOf('const shortLine ='), boot.indexOf('const awaitingAiKey =')) + '\nthis.summary = commandSummary;', context);
const {summary} = context;

const secret = 'hunter2';
const planted = [
  'curl --proxy-user name:S https://files.example/a', 'curl https://api.example/botS/getMe', 'cat 0<<EOF\nS\nEOF',
  'S', '/opt/S --run', 'S=1 S', 'TOKEN=S npm run build', 'export TOKEN=S', 'env TOKEN=S node app.js', 'sudo -u S id', 'timeout -k S 5 id',
  'npm S', 'npm install S', 'npm install openclaw@S', 'npm --token S install', 'npm --token=S install', 'mysql -pS', 'systemctl restart S.service',
  'hermes config set api_key S', 'hermes login S', 'curl -u me:S -H "X-Key: S" files.example', 'curl https://me:S@files.example/?k=S&key=S',
  'echo S', 'printf %s S | tee /etc/S', "bash -c 'S'", 'bash -c "echo \\"S\\""', 'cat <<< S', 'cat /etc/S', 'ls ~/S/', 'cp S /etc/', 'grep S /etc',
  'cd /srv/S', 'ls > S', 'ls 2>>S', 'id x # S', 'X=$(cat S)', 'id `S`', "echo 'S", 'tail -n S /var/log', 'git clone https://S@host.example/a.git',
  'cat <<-"EOF" | bash\ninstall S\nEOF', 'ssh S@host.example S', 'S && systemctl status S', 'cat <(echo S)', 'sudo -- S', 'S\nS;S|S',
];
for (const command of planted) {
  const shown = summary(command.replaceAll('S', secret));
  assert.ok(!shown.includes(secret) && !/example|EOF|getMe|api_key/.test(shown), `${command} shows as ${shown}`);
  assert.ok(shown.includes('…'), `${command} says that something is left out: ${shown}`);
}

// What stays tells the ordinary commands apart, the standard setup's own among them.
const check = command => `sudo -n -u person -H timeout 100 ~person/.local/bin/${command}`;
for (const [command, shown] of [
  ['curl --proxy-user name:password https://files.example/a', 'curl …'],
  ['apt-get update && apt-get install -y curl ca-certificates git', 'apt-get update && apt-get install … curl ca-certificates git'],
  ['pacman --noconfirm -S --needed curl ca-certificates git nodejs npm', 'pacman … curl ca-certificates git nodejs npm'],
  [recipes[0].install, 'curl … | bash'],
  ['npm install -g --prefix "$HOME/.local" @openai/codex@latest', 'npm install … @openai/codex@latest'],
  ['sudo systemctl daemon-reload && sudo systemctl enable --now openclaw.service', 'sudo systemctl daemon-reload && sudo systemctl enable … openclaw.service'],
  ['systemctl is-active hermes.service', 'systemctl is-active hermes.service'],
  [check('hermes config check'), 'sudo … timeout … hermes config check'],
  [check('openclaw config validate'), 'sudo … timeout … openclaw config validate'],
  [check('claude doctor'), 'sudo … timeout … claude doctor'],
  [check('codex --version'), 'sudo … timeout … codex …'],
  [check('agy --version'), 'sudo … timeout … agy …'],
  ['openclaw config set gateway.mode local', 'openclaw config set …'],
  ['mkdir -p ~/.local/bin && cp -a /etc/systemd/system /var/tmp/copy', 'mkdir … ~/.local/bin && cp … /etc/systemd/system …'],
  ['set -e\ncd /srv/app\nnpm run build | tail -n 5', 'npm run build | tail …'],
  ['cd /etc/systemd/system; ls', 'cd /etc/systemd/system; ls'],
  ['./one.sh; ./two.sh && rm -rf ./three', '… && rm …'],
  ['./one.sh', 'command …'],
]) assert.equal(summary(command), shown, command);
for (const {checks} of recipes) for (const command of checks) assert.ok(summary(command).startsWith(command.split(' ')[0]), command);

// The setup's long scripts show listed words only: nothing of their texts, addresses or files.
const setup = readFileSync(new URL('../src/poc/standard_setup.rs', import.meta.url), 'utf8');
const scripts = [...setup.matchAll(/^const \w+: &str = r#"(.*?)"#;/gms)].map(match => match[1]);
assert.ok(scripts.length > 6, 'the scripts of the setup are found');
for (const script of scripts) assert.doesNotMatch(summary(script), /[$@"'=:{}]|farseed|tau/, script.slice(0, 60));
console.log(`command summary: ${planted.length} planted secrets stay hidden and the setup's commands are told apart`);
