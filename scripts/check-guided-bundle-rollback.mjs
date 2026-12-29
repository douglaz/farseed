// Checks the guided Standard AI Bundle setup, its mandatory pre-change restore point and the
// one-tap rollback card three ways: the recipe helpers on their own, the real page in headless
// Chrome (dark 390x844, light 360x644) driven with synthetic worker replies, and mutations that
// remove one guard each and must make a control fail. Offline: no build and no network.
// With --each, every page control runs on its own and reports its result. The page is read from
// the current directory, so the controls can be pointed at another checkout of it.
import assert from 'node:assert/strict';
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {pathToFileURL} from 'node:url';
import {launchBrowser, pageSources, writePage} from './offline-page.mjs';
import {assertMobileLayout, screenProblems} from './serve-browser.mjs';

const recipesUrl = new URL('../www/ui/recipes.js', import.meta.url);
const live = await import(recipesUrl);
const {goalText} = await import(new URL('../www/ui/goals.js', import.meta.url));

const delivered = 'Delivered (service and TCP checks only)';
const point = {name: '20261222T230005Z-a1b2c3d4', created_utc: '2026-12-22T23:00:05Z', tools: ['hermes', 'claude-code', 'codex'],
  bytes: 40960, verified: true, before_rollback: false};
const newer = {name: '20261223T010000Z-0badf00d', created_utc: '2026-12-23T01:00:00Z', tools: ['hermes'], bytes: 4096,
  verified: true, before_rollback: false};
const older = {name: '20261221T120000Z-01d01d01', created_utc: '2026-12-21T12:00:00Z', tools: ['hermes'], bytes: 4096,
  verified: true, before_rollback: false};
const safety = {name: '20261223T020000Z-5afe5afe', created_utc: '2026-12-23T02:00:00Z', tools: point.tools, bytes: 40960,
  verified: true, before_rollback: true};
// The worker's own words and mark for a changed host key, from the module that sends them.
const steps = await readFile(new URL('../src/poc/rollback.rs', import.meta.url), 'utf8');
assert.match(steps, /"error": why, "host_key": why == HOST_KEY_LATER/);
const fixtures = {
  hostKeyLater: steps.match(/const HOST_KEY_LATER: &str = "([^"]+)"/)[1],
  point, newer, older, safety, delivered,
  vaultViews: process.env.ROLLBACK_VIEWS && JSON.parse(await readFile(process.env.ROLLBACK_VIEWS, 'utf8')),
  hermesGoal: live.guidedBundleGoal('bundle', ['hermes'], '', {restorePoint: point}),
  newerGoal: live.guidedBundleGoal('bundle', ['hermes', 'claude-code', 'codex'], '', {restorePoint: newer}),
  guidedGoal: live.guidedBundleGoal('bundle', ['hermes', 'claude-code', 'codex'], '', {restorePoint: point}),
  manageGoal: live.guidedBundleGoal('manage', ['hermes', 'codex'], '', {restorePoint: point}),
  manualGoal: goalText('bundle', [{id: 'hermes', name: 'Hermes'}], ''),
};

// ---------------------------------------------------------------------------------------------
// The recipe helpers on their own.
// ---------------------------------------------------------------------------------------------
function recipeControls(mod) {
  const {recipes, restoreTools, defaultGuidedBundleIds, guidedBundleOptions, guidedBundleSelection, guidedBundleSummary,
    guidedBundleGoal, guidedGoalPoint, guidedGoalTools, guidedStepStates, restorePointScope, restoreStamp, rollbackScopeText,
    rollbackAssessment, rollbackState, taskVerification} = mod;
  const checksPassed = task => Boolean(task?.verdict?.startsWith('Delivered (')) && Array.isArray(task.read_plan) &&
    task.read_plan.length > 0 && task.read_plan.length === task.verification?.length &&
    task.verification.every(item => item.observation?.value === true);

  assert.deepEqual(defaultGuidedBundleIds, ['hermes', 't3code'], 'an agent and the app to talk to it are the default picks');
  const options = guidedBundleOptions();
  assert.deepEqual(options.map(item => item.id), recipes.map(item => item.id));
  for (const recipe of recipes) {
    const option = options.find(item => item.id === recipe.id);
    assert.equal(option.selected, defaultGuidedBundleIds.includes(recipe.id));
    assert.deepEqual(option.checks, recipe.checks);
    assert.deepEqual(option.preserve, recipe.preserve);
  }
  assert.deepEqual(guidedBundleSelection(['codex', 'hermes', 'claude-code']).map(item => item.id), ['hermes', 'claude-code', 'codex']);
  assert.deepEqual(guidedBundleSelection([]).map(item => item.id), defaultGuidedBundleIds);

  // The plan, the snapshot's credential scope and what a rollback does not reverse.
  const summary = guidedBundleSummary(['hermes', 'claude-code', 'codex']);
  assert.match(summary.installSummary, /Hermes, Claude Code, Codex and verify hermes\.service/);
  assert.match(summary.restorePointSummary, /verified restore point/);
  assert.match(summary.restorePointSummary, /does not uninstall an npm tool that was new/);
  assert.match(summary.snapshotDisclosure, /~\/\.hermes\/\.env/);
  assert.match(summary.snapshotDisclosure, /sign-in tokens, API keys and \.env files/);
  assert.match(summary.approvalSummary, /separate approval/);
  assert.doesNotMatch(summary.approvalSummary, /never read, printed or copied automatically/);
  assert.deepEqual(summary.restoreSpec, restoreTools(['hermes', 'claude-code', 'codex']));
  assert.deepEqual(guidedBundleSummary(['codex'], {proven: ['hermes']}).scope.ids, ['hermes', 'codex'], 'the snapshot also covers proven tools');
  const scope = rollbackScopeText(restorePointScope(['hermes', 'codex']));
  assert.match(scope.leaves, /not installed when the point was saved stays installed \(Codex\)/);
  assert.ok(scope.restores.some(line => line.includes('@openai/codex')));
  assert.match(scope.verifiedMeans, /not a complete reversal/);
  assert.equal(restoreStamp('2026-12-22T23:00:05Z'), '2026-12-22 23:00:05 UTC');
  assert.equal(restoreStamp('2026-12-22T23:00'), undefined);

  // The goal: fixed step order, the bound point by name and time, only the selected recipes.
  const goal = guidedBundleGoal('bundle', ['claude-code', 'hermes'], 'Keep port 8080.', {restorePoint: point});
  assert.equal(goal, guidedBundleGoal('bundle', ['hermes', 'claude-code'], 'Keep port 8080.', {restorePoint: point}));
  const order = ['Step 1 (Pre-change restore point):', 'Step 2 (Install and configure):', 'Step 3 (Verify checks and services):']
    .map(text => goal.indexOf(text));
  assert.ok(order[0] > 0 && order[1] > order[0] && order[2] > order[1], 'steps 1, 2, 3 in order');
  assert.ok(goal.includes(`Verified restore point ${point.name} (2026-12-22 23:00:05 UTC)`));
  assert.ok(goal.includes('claude doctor (advisory only)') && goal.includes('systemctl is-active hermes.service'));
  assert.ok(!goal.includes(recipes.find(item => item.id === 'openclaw').install), 'unselected recipes stay out');
  assert.ok(goal.endsWith('\n\nAdditional instructions: Keep port 8080.'));
  assert.equal(guidedGoalPoint(goal), point.name);
  assert.deepEqual(guidedGoalTools(goal), ['hermes', 'claude-code']);
  assert.equal(guidedGoalPoint(fixtures.manualGoal), undefined, 'a manual goal binds no point');

  // Verification: every non-advisory check of each selected tool, its version check included.
  let serial = 0;
  const exec = (command, exit_status, stdout = '') => [`call-${++serial}`, {name: 'exec', arguments: {machine: 'box-a', command}},
    {content: {exit_status, stdout}}];
  const running = {read_plan: [{kind: 'running', service: {name: 'hermes'}}],
    verification: [{command: "systemctl is-active -- 'hermes'.service", observation: {kind: 'running', value: true}}]};
  const guided = completed => ({machine: 'box-a', verdict: delivered, goal: fixtures.guidedGoal, ...running, completed});
  const passing = [exec('hermes --version', 0, 'hermes 1.4.0'), exec('hermes config check', 0, 'ok'),
    exec('claude --version', 0, '2.1.0'), exec('claude doctor', 1, 'advisory warning'), exec('codex --version', 0, 'codex-cli 0.46.0')];
  assert.equal(taskVerification(guided(passing), checksPassed).kind, 'passed', 'an advisory failure keeps the proof');
  const badVersion = taskVerification(guided([...passing.slice(0, 4), exec('codex --version', 127, '')]), checksPassed);
  assert.equal(badVersion.kind, 'failed');
  assert.deepEqual(badVersion.failedChecks, ['codex --version']);
  const silent = taskVerification(guided(passing.slice(0, 2)), checksPassed);
  assert.equal(silent.kind, 'unconfirmed', 'a selected tool without results is not passed');
  assert.ok(silent.missingChecks.includes('claude --version') && silent.missingChecks.includes('codex --version'));
  const manual = {machine: 'box-a', verdict: delivered, goal: fixtures.manualGoal, ...running, completed: passing.slice(0, 2)};
  assert.equal(taskVerification(manual, checksPassed).kind, 'passed', 'a manual run is judged on the tools it shows');
  const summaryTask = {summary: true, id: 't', machine: 'box-a', status: 'complete', goal: fixtures.manualGoal, verdict: delivered};
  assert.equal(taskVerification(summaryTask, checksPassed).kind, 'unavailable', 'a summary is not a failed check');

  const steps = task => guidedStepStates({connected: true, hasTarget: true, showRestore: true, restore: {point: {name: point.name}},
    task, health: {kind: 'ok'}, checksPassed});
  assert.deepEqual(steps(guided(passing)).verify, ['Passed', 'ok']);
  assert.deepEqual(steps(guided(passing)).restorePoint, ['Saved · verified', 'ok']);
  assert.deepEqual(steps(guided([...passing.slice(0, 4), exec('codex --version', 1)])).verify, ['Review findings', 'warn']);
  assert.deepEqual(steps({...summaryTask, goal: fixtures.guidedGoal}).verify, ['Checks not recorded', 'warn']);

  // The card: only the run's own recorded point, never another one, and the latest rollback first.
  const failed = guided([exec('hermes --version', 0, 'hermes 1.4.0'), exec('hermes config check', 1, 'broken')]);
  const view = {known: true, points: [newer, point]};
  assert.equal(rollbackAssessment({task: guided(passing), pointsView: view, health: {kind: 'ok'}, checksPassed}).show, false);
  const stopped = {...guided(passing), status: 'paused', verdict: undefined};
  const offer = rollbackAssessment({task: stopped, pointsView: view, checksPassed});
  assert.match(offer.reason, /paused before it finished/);
  assert.deepEqual([offer.state, offer.tone, offer.action?.name], ['offer', '', point.name], 'a stopped setup can be rolled back, and nothing recommends it');
  const broken = failed_check => rollbackAssessment({task: {...stopped, standard_setup: {failed: true, failed_check, step: 'Codex: x'}}, pointsView: view, checksPassed});
  assert.deepEqual([broken(false).state, broken(true).state], ['offer', 'recommend'], 'only a failed check of the fixed steps recommends it');
  assert.match(broken(true).reason, /stopped: “Codex: x” failed\.$/);
  assert.equal(rollbackAssessment({task: stopped, session: {pending_requirements: {}}, pointsView: view, checksPassed}).show, false, 'a pending approval recommends no rollback');
  const recommend = rollbackAssessment({task: failed, pointsView: view, health: {kind: 'ok'}, checksPassed});
  assert.equal(recommend.state, 'recommend');
  assert.equal(recommend.action?.name, point.name, 'the run’s bound point, not the newest one');
  assert.equal(recommend.stamp, '2026-12-22 23:00:05 UTC');
  assert.match(recommend.reason, /^The Standard AI Bundle setup finished, but these checks failed: hermes config check\./);
  const unlisted = rollbackAssessment({task: failed, pointsView: {known: true, points: [newer]}, health: {kind: 'ok'}, checksPassed});
  assert.equal(unlisted.action, undefined, 'no shortcut without the bound point');
  assert.match(unlisted.unavailable, /not on this server/);
  const interrupted = rollbackAssessment({task: guided(passing), pointsView: view, rollback: rollbackState({...view, interrupted: {point: point.name}}), checksPassed});
  assert.equal(interrupted.action?.label, 'Finish interrupted rollback');
  assert.equal(rollbackAssessment({task: {...summaryTask, verdict: 'Handed over with findings'}, pointsView: view, checksPassed}).show, false,
    'a manual run is never offered another run’s point');
  // A warning from before the run stays beside the run's own point. One from after it leads.
  for (const [kind, words] of [['partial', 'npm could not reinstall'], ['incomplete', 'finished incomplete']]) {
    const warned = answered => {
      const seen = {...view, answered, rollback_at: 7, rollback: {name: older.name, safety: safety.name, checks: [], npm: [], verdict: {kind}}};
      return rollbackAssessment({task: failed, pointsView: seen, rollback: rollbackState(seen), health: {kind: 'ok'}, checksPassed});
    };
    const [current, earlier] = [warned(false), warned(true)];
    assert.deepEqual([current.state, current.pointName, current.mark], [kind, older.name, 7]);
    assert.deepEqual([earlier.state, earlier.action?.name, earlier.mark], ['recommend', point.name, 7]);
    assert.match(earlier.reason, /these checks failed: hermes config check\. Last recorded result — /);
    const seen = {...view, answered: true, rollback_at: 7, rollback: {name: older.name, safety: safety.name, checks: [], npm: [], verdict: {kind}}};
    assert.equal(rollbackAssessment({task: stopped, pointsView: seen, rollback: rollbackState(seen), checksPassed}).state, 'recommend', 'a failed rollback before a stopped setup');
    assert.ok(earlier.reason.includes(words), earlier.reason);
  }
  const upgrade = {...failed, goal: fixtures.manageGoal};
  assert.match(rollbackAssessment({task: upgrade, pointsView: view, checksPassed}).reason, /^The tool upgrade finished/);

  // One state for both cards and the server summary.
  const missing = [{package: '@openai/codex', version: '0.46.0', installed: false}];
  const checks = [{tool: 'hermes', command: 'hermes config check', passed: false, required: true}];
  const ran = (kind, more = {}) => ({rollback: {name: older.name, safety: safety.name, checks: [], npm: [],
    verdict: kind && {kind}, ...more}});
  const ok = ran('verified');
  const open = {unsettled_rollback: point.name};
  for (const [view, state, words = []] of [
    [undefined, undefined],
    [{}, undefined],
    [{rollback: null}, undefined],
    [ok, 'verified'],
    [{...ok, answered: true}, undefined],
    [{...ok, saved_since: true}, 'verified'],
    [ran('partial', {npm: missing}), 'partial', ['@openai/codex@0.46.0']],
    [{...ran('partial'), answered: true}, 'partial'],
    [{...ran('partial'), saved_since: true}, 'partial'],
    [ran('incomplete', {checks, npm: missing}), 'incomplete', ['hermes config check', '@openai/codex@0.46.0']],
    [ran(null), 'unknown', ['result is unknown']],
    [{...ok, ...open}, 'pending'],
    [{...ok, ...open, interrupted: {point: older.name}}, 'pending'],
    [{...ok, unsettled: 'Saving', unsettled_rollback: null}, 'verified'],
    [{...ok, interrupted: {point: point.name}}, 'interrupted'],
  ]) {
    const result = rollbackState(view);
    assert.equal(result?.state, state, JSON.stringify(view));
    for (const word of words) assert.ok(result.text.includes(word), result.text);
    if (state === 'unknown') assert.doesNotMatch(result.text, /failed|could not be put back/);
  }
  // Result × vault view. An absent view supplies no history. A stale view keeps its recorded result.
  const interruptedText = 'A rollback was interrupted before it finished. Finish it to leave the server in a known state.';
  const failedText = 'The rollback finished incomplete. These checks failed: hermes config check. npm could not reinstall @openai/codex@0.46.0.';
  const history = [
    ['verified', ok, 'Rolled back · verified', 'The saved files are back, the services are in their saved state and the tools’ checks pass.'],
    ['partial', ran('partial', {npm: missing}), 'Rollback partial', 'The saved files and services are back and checked, but npm could not reinstall @openai/codex@0.46.0.'],
    ...[true, false].map(reverted => [reverted ? 'reverted' : 'failed revert',
      ran('incomplete', {checks, npm: missing, verdict: {kind: 'incomplete', reverted}}), 'Rollback incomplete',
      failedText + (reverted ? ' The server was put back as it was before the rollback.' : ' The server could not be put back as it was.')]),
    ['unknown', ran(null), 'Rollback result unknown', 'The rollback’s result is unknown.'],
  ];
  const pendingText = 'Checking what the last step did on the server…';
  for (const [kind, record, label, text] of history) {
    for (const mode of ['none', 'cached', 'fresh', 'open', 'interrupted', 'marked']) {
      const view = mode === 'none' ? undefined : {...record, rollback_at: 7, ...(mode === 'open' && open),
        interrupted: mode === 'interrupted' && {point: older.name, safety: safety.name}};
      const fresh = !['none', 'cached'].includes(mode);
      const result = rollbackState(view, fresh, mode === 'marked' ? 7 : undefined);
      const warn = kind !== 'verified' && mode !== 'marked';
      const guide = warn && ['cached', 'fresh'].includes(mode);
      const last = warn && 'Last recorded result — ' + text;
      const expected = !view || (kind !== 'verified' && mode === 'marked') ? undefined
        : mode === 'open' ? ['Rolling back…', [pendingText, last].filter(Boolean).join(' ')]
        : mode === 'interrupted' ? ['Rollback interrupted', [interruptedText, last].filter(Boolean).join(' ')]
        : [label, [text, guide && 'Fix the problem with the usual actions or roll back again, then mark this result as handled.'].filter(Boolean).join(' ')];
      const row = [kind, mode].join(' / ');
      if (process.env.ROLLBACK_TABLE && mod === live) console.log(row, JSON.stringify(expected ?? null));
      assert.deepEqual(result && [result.label, result.text], expected, row);
      assert.equal(result?.mark, guide && fresh ? 7 : undefined, row);
    }
  }
  const means = rollbackScopeText(restorePointScope(['hermes'])).verifiedMeans;
  assert.match(means, /the required checks passed: those that are not advisory and passed when the point was saved\. Other checks can still fail\./);
  assert.doesNotMatch(means, /every check|passes again|already failed/);
}

// ---------------------------------------------------------------------------------------------
// The real page. Each control runs on a fresh page with a stand-in worker.
// ---------------------------------------------------------------------------------------------
function pageKit(fixtures) {
  const q = selector => document.querySelector(selector);
  const qa = selector => [...document.querySelectorAll(selector)];
  const visible = node => Boolean(node?.checkVisibility());
  const screen = () => document.body.dataset.screen;
  const check = (ok, text) => { if (!ok) throw Error(text); };
  const message = data => workers.at(-1).onmessage({data});
  const posted = () => window.postedToWorker.map(item => item?.request ?? item);
  const asks = kind => posted().map(item => item?.restore_points).filter(item => item?.ask?.kind === kind);
  const ask = kind => asks(kind).at(-1);
  // The worker's lifecycle generation; a replaced worker starts a new one.
  let generation = '1';
  const setGeneration = value => { generation = value; };
  const answer = (asked, body) => message({restore_points: {generation, request: asked.request, ...body}});
  const send = report => {
    if (report.state === 'unlocked') message({fleet_vault: report.vault ?? 'A'.repeat(22)});
    const {state, vault, ...rest} = structuredClone(report);
    message({store: {store_state: state, ...rest}});
  };
  const base = (extra = {}) => ({
    holdings_stamp: 1, state: 'unlocked', lifecycle_state: 'running', lifecycle_generation: generation, vault: 'A'.repeat(22),
    seed_backup_stage: 'inactive', seed_backup_owed: false, seed_backup_completion: 'completed',
    poc_configuration: {key_set: true, configuration: {endpoint: 'https://ai.example/v1/chat/completions', model: 'm'}},
    credit: {account: true, can_start: true, balance: 1.0},
    poc_targets: [{machine: 'box-a', host: 'box-a.lan', port: 22, user: 'farseed', pin: 'SHA256:' + 'A'.repeat(43)}],
    sessions: [], tasks: [], setup: [], ...extra,
  });
  // Every health read the page asked for is answered once.
  const answered = new Set();
  const health = (active = true) => {
    for (const item of posted().map(entry => entry?.server_health).filter(Boolean)) {
      if (item.unit || answered.has(item.request)) continue;
      answered.add(item.request);
      message({server_health: {generation, request: item.request, health: {
        checked_utc: Math.floor(Date.now() / 1000), state: 'read', load1: 15, cores: 2, mem_total: 4096, mem_available: 2048,
        disk_total: 1000, disk_available: 700, uptime_secs: 7200, units: [{unit: 'hermes', active, enabled: true}],
        failed_units: active ? [] : ['hermes.service']}}});
    }
  };
  let serial = 0;
  const exec = (command, exit_status, stdout = '') => [`call-${++serial}`, {name: 'exec', arguments: {machine: 'box-a', command}},
    {content: {exit_status, stdout, stderr: '', job: `job-${serial}`}}];
  const service = value => ({read_plan: [{kind: 'running', service: {name: 'hermes'}}],
    verification: [{command: "systemctl is-active -- 'hermes'.service", observation: {kind: 'running', value}}]});
  const at = id => `s-${(/\d+$/.exec(id)?.[0] ?? 1) * 10}`;
  const task = (id, fields) => ({requests: 2, steps: 4, limits: {requests: 100, steps: 200}, template: null, block_origins: {},
    cycle_timings: [], findings: [], id, machine: 'box-a', start_session: at(id), status: 'complete', ...fields});
  const passing = () => [exec('hermes --version', 0, 'hermes 1.4.0'), exec('hermes config check', 0, 'ok'),
    exec('claude --version', 0, '2.1.0 (Claude Code)'), exec('claude doctor', 1, 'advisory warning'), exec('codex --version', 0, 'codex-cli 0.46.0')];
  const failedRun = id => task(id, {verdict: 'Handed over with findings', goal: fixtures.guidedGoal, ...service(true),
    completed: [exec('hermes --version', 0, 'hermes 1.4.0'), exec('hermes config check', 1, 'broken config')]});
  let position = 0;
  const points = (list, more = {}) => ({position: ++position, rollback_at: more.rollback ? position : 0, answered: false, known: true, points: list, more: 0, free_kib: 900000, leftover: 0, interrupted: null,
    rollback: null, unsettled: null, unsettled_rollback: /^Restore (.+)\.$/.exec(more.unsettled)?.[1] ?? null, relist: false, ...more});
  const openList = report => {
    send(report);
    if (screen() === 'ai-chat') q('#v1-chat-typed').click();
    else if (screen() !== 'home') toHome();
    check(screen() === 'home', `expected home, got ${screen()}`);
  };
  // The status box-a shows on the Servers list.
  const listed = () => q('#m2-home-machines [data-machine-name="box-a"] .pill').textContent;
  // Locked and unlocked again, up to the Servers list, with no server opened.
  const relock = report => {
    send({...base(), state: 'locked'});
    openList(report);
  };
  const openServer = (report, view, expected = 'machine-detail') => {
    openList(report);
    q('[data-machine-name="box-a"]').click();
    check(screen() === expected, `expected ${expected}, got ${screen()}`);
    health();
    const viewAsk = asks('view').filter(item => item.machine === 'box-a').at(-1);
    if (viewAsk) answer(viewAsk, {view});
  };
  const toHome = () => {
    for (let tries = 0; screen() !== 'home' && tries < 4; tries++) q('#m4-back').click();
    check(screen() === 'home', `expected home, got ${screen()}`);
  };
  const card = () => ['#rollback-card', '#work-rollback-card', '#ready-rollback-card'].map(q).find(visible);
  const cardPill = () => card()?.querySelector('.guided-header .pill')?.textContent;
  const trigger = () => card()?.querySelector('[data-guided-rollback]');
  const startButton = () => qa('[data-work-machine="box-a"] [data-m2-start]').find(visible);
  // What Start sent: the credit start or the own-key bind, each with its goal.
  const startRequest = () => posted().map(item => item?.credit_request?.action === 'start' ? item.credit_request : item?.poc_bind)
    .filter(Boolean).at(-1);
  const verifyPill = () => q('#m2-progress').children[3].lastElementChild.textContent;
  // The page's one-second timer, after `ms` more of the clock.
  const tick = ms => {
    window.clockSkew += ms;
    for (const run of window.intervals) run();
  };
  const guard = label => {
    const current = assertMobileLayout();
    check(document.documentElement.scrollWidth <= innerWidth, `${label}: horizontal overflow on ${current}`);
    const problems = screenProblems();
    check(!problems.length, `${label}: ${problems.join('; ')}`);
  };
  const touch = (node, label) => {
    check(visible(node), `${label}: not visible`);
    const height = node.getBoundingClientRect().height;
    check(height >= 48, `${label}: touch target ${height.toFixed(1)}px < 48px`);
  };
  // A new server's install up to its saved point: consent, Save, the step named `name`, and a
  // saved reply naming `replyName`.
  const saveGuided = ({name = fixtures.point.name, replyName = name, listed = [fixtures.point]} = {}) => {
    const consent = q('[data-guided-consent]');
    if (!consent.checked) consent.click();
    q('#guided-save').click();
    const preview = ask('preview');
    check(preview?.ask?.want?.kind === 'snapshot', 'Save asks for a snapshot step');
    answer(preview, {approval: ['Saves a restore point on this server.'], step: {kind: 'snapshot', name, tools: preview.ask.want.tools}});
    check(q('#m11-approve').open && !visible(q('#m11-approve-skip')), 'the mandatory snapshot cannot be skipped');
    const before = asks('run').length;
    q('#m11-approve-yes').click();
    health();
    check(asks('run').length === before + 1, 'the snapshot runs after its confirmation');
    answer(ask('run'), {settled: 'done', outcome: {kind: 'saved', verified: true, name: replyName, bytes: 4096, files: 3},
      view: points(listed)});
  };
  // A rollback from the visible card, confirmed; returns its run ask.
  const rollBack = expected => {
    const button = trigger();
    check(visible(button) && !button.disabled, `rollback trigger ready (card says ${cardPill()})`);
    check(button.dataset.guidedRollback === expected, `rollback targets ${expected}, not ${button.dataset.guidedRollback}`);
    const before = asks('run').length;
    button.click();
    const preview = ask('preview');
    check(preview?.ask?.want?.kind === 'restore' && preview.ask.want.name === expected, 'the preview names the same point');
    answer(preview, {approval: [`Restore ${expected}.`], step: {kind: 'restore', name: expected}});
    q('#m11-approve-yes').click();
    health();
    check(asks('run').length === before + 1, 'the rollback runs after its confirmation');
    return ask('run');
  };
  const restored = (name, verdict, extra = {}) => ({kind: 'restored', name, safety: fixtures.safety.name,
    verdict: verdict === 'incomplete' ? {kind: verdict, reverted: true} : {kind: verdict},
    checks: [{tool: 'hermes', command: 'hermes config check', passed: verdict !== 'incomplete', required: true}],
    units: [], npm: [], ...extra});
  // The record of a completed rollback as returned in the view.
  const journal = ({name, safety, verdict, checks, npm}, session = 'probe-15') => ({rollback: {session, name, safety, verdict,
    checks: checks.filter(item => !item.passed), npm: npm.filter(item => !item.installed)}});
  // What a rollback can leave behind, each brought up on box-a's page: `drive` does so, and every place
  // that shows the state must then read `pill`, `words` and `status`.
  const missing = [{package: '@openai/codex', version: '0.46.0', installed: false}, {package: 'openclaw', version: '2026.12.1', installed: false}];
  const versions = ['@openai/codex@0.46.0', 'openclaw@2026.12.1'];
  const {point, older} = fixtures;
  const passed = goal => base({tasks: [task('1', {verdict: fixtures.delivered, goal, ...service(true), completed: passing()})]});
  const reload = (report, view) => {
    send({...base(), state: 'locked'});
    openServer(report, view);
  };
  const list = [fixtures.safety, point, older];
  const partial = journal(restored(older.name, 'partial', {npm: missing}));
  const [incomplete, reverted] = [false, true].map(value => journal(restored(point.name, 'incomplete', {npm: missing, verdict: {kind: 'incomplete', reverted: value}})));
  const unknown = {rollback: {...partial.rollback, verdict: null, npm: []}};
  const attention = 'Needs attention';
  const rollbackCases = [
    ['work on one point, then a partial rollback to another', () => reload(passed(fixtures.guidedGoal), points(list, partial)),
      {pill: 'Rollback partial', words: versions, status: attention}],
    ['manual work, then a partial rollback', () => reload(passed(fixtures.manualGoal), points(list, partial)),
      {pill: 'Rollback partial', words: versions, status: attention}],
    ['a verified rollback, then one still open', () => reload(base({tasks: [failedRun('1')]}), points(list, {...journal(restored(point.name, 'verified')),
      unsettled: `Rolls this server back to the restore point ${point.name}.`, unsettled_rollback: point.name})),
      {pill: 'Rolling back…', words: ['Checking what the last step did on the server'], status: attention}],
    ['a failed check and missing versions', () => reload(base({tasks: [failedRun('1')]}), points(list, incomplete)),
      {pill: 'Rollback incomplete', words: ['hermes config check', ...versions, 'could not be put back'], status: attention}],
    ['a failed check and missing versions, put back', () => reload(base({tasks: [failedRun('1')]}), points(list, reverted)),
      {pill: 'Rollback incomplete', words: ['hermes config check', ...versions, 'was put back'], status: attention}],
    ['two views in reverse journal order', () => {
      const report = base({tasks: [failedRun('1')]});
      reload(report, points(list));
      const run = rollBack(point.name);
      const verified = restored(point.name, 'verified');
      const earlier = points(list, journal(verified));
      const later = points(list, partial);
      const count = asks('view').length;
      send({...report, held: [{id: 'held', kind: 'step', machine: 'box-a'}]});
      send(report);
      check(asks('view').length > count, 'a separate read is in flight');
      answer(ask('view'), {view: later});
      answer(run, {settled: 'done', outcome: verified, view: earlier});
      health();
    }, {pill: 'Rollback partial', words: versions, status: attention}],
    ['an old reply after a newer journal result', () => {
      reload(base({tasks: [failedRun('1')]}), points(list));
      answer(rollBack(point.name), {settled: 'done', outcome: restored(point.name, 'verified'), view: points(list, partial)});
      health();
    }, {pill: 'Rollback partial', words: versions, status: attention}],
    ['an unknown result before the view arrives', () => {
      reload(passed(fixtures.manualGoal), points(list, unknown));
      relock(passed(fixtures.manualGoal));
      q('[data-machine-name="box-a"]').click();
      health();
    }, {pill: 'Rollback result unknown', words: ['result is unknown'], status: attention}],
    ['an unknown result after the read failed', () => answer(asks('view').at(-1), {error: 'The app is busy.'}),
      {pill: 'Rollback result unknown', words: ['result is unknown'], status: attention}],
    ['settings backup without proof, shortened on other work', () => {
      const backup = task('2', {verdict: fixtures.delivered, goal: 'Back up the settings of the AI tools', ...service(true), completed: passing()});
      reload(base({tasks: [backup]}), points(list, incomplete));
      check(q('#m2-machine-live').textContent === attention, 'the full report warns');
      const [box] = base().poc_targets;
      send(base({poc_targets: [box, {...box, machine: 'box-b'}], tasks: [
        {...backup, summary: true, completed: undefined, read_plan: undefined, verification: undefined},
        {...failedRun('3'), machine: 'box-b'}]}));
      health();
    }, {pill: 'Rollback incomplete', words: versions, status: attention}],
    ['refused retry after a save', () => {
      reload(base({tasks: [failedRun('1')]}), points(list, {...incomplete, saved_since: true}));
      const run = rollBack(point.name);
      answer(run, {settled: 'done', outcome: {kind: 'refused', reason: {kind: 'no_point'}},
        view: points(list, {saved_since: true, ...incomplete})});
      check(q('#m11-approve').open && q('#m11-approve-state').textContent.includes('no longer on the server'), 'the window says why');
      q('#m11-approve-no').click();
    }, {pill: 'Rollback incomplete', words: versions, status: attention}],
    ['earlier saved warning before the view', () => {
      send({...base(), state: 'locked'});
      localStorage.setItem('farseed-servers', JSON.stringify({vault: base().vault, removed: [], known: {'box-a': {
        tools: {}, incomplete: {name: point.name, safety: fixtures.safety.name, run: '1|s-10', answered: false}}}}));
      openList(passed(fixtures.manualGoal));
      q('[data-machine-name="box-a"]').click();
      health();
    }, {pill: 'Rollback result unknown', words: ['result is unknown'], status: attention}],
    ['earlier saved warning after a failed read', () => answer(asks('view').at(-1), {error: 'Read failed.'}),
      {pill: 'Rollback result unknown', words: ['result is unknown'], status: attention}],
    ['safety point dropped, warning retained', () => {
      reload(passed(fixtures.manualGoal), points([older], partial));
      check(!visible(q('#m11-points-undo')), 'no undo after the safety point disappears');
    }, {pill: 'Rollback partial', words: versions, status: attention}],
    ['unverified safety point', () => {
      reload(passed(fixtures.manualGoal), points([{...fixtures.safety, verified: false}, older], partial));
      check(!visible(q('#m11-points-undo')), 'no undo from an unverified safety point');
    }, {pill: 'Rollback partial', words: versions, status: attention}],
    ['a verified rollback', () => reload(passed(fixtures.manualGoal), points(list, journal(restored(point.name, 'verified')))),
      {pill: 'Rolled back · verified', words: [], status: 'Health not checked'}],
  ];
  // Runs every case and reads one place after each; all cases that read wrong are named together.
  const eachRollback = read => {
    const wrong = [];
    for (const [what, drive, expected] of rollbackCases) {
      drive();
      const problem = read(expected);
      if (problem) wrong.push(`${what} (${problem})`);
    }
    check(!wrong.length, wrong.join('; '));
  };
  // What is wrong with a card's pill and text.
  const misread = (pill, text, expected) => pill !== expected.pill ? `says ${pill}` : expected.words.find(word => !text.includes(word))
    ? `omits ${expected.words.filter(word => !text.includes(word))}` : expected.pill.includes('unknown') && /checks failed|could not be put back/.test(text) ? `claims ${text}` : '';
  return {q, qa, visible, screen, check, message, posted, asks, ask, answer, send, base, health, exec, service, task, passing,
    failedRun, points, openServer, toHome, card, cardPill, trigger, startButton, startRequest, verifyPill, tick, guard, touch, saveGuided,
    rollBack, restored, setGeneration, listed, relock, at, journal, eachRollback, misread};
}

const pageControls = {
  // Both Standard AI Bundle entry points open the guided picker and its mandatory restore point.
  'standard-install-guided'(kit) {
    const {q, qa, visible, screen, check, send, base, openServer, toHome, startButton, points} = kit;
    openServer(base(), points([]));
    check(q('#m2-continue').textContent === 'Install the Standard AI Bundle', 'a new server offers the install');
    q('#m2-continue').click();
    check(screen() === 'installing', `the install opens the work screen, got ${screen()}`);
    check(visible(q('#guided-gate')), 'an untouched pick still opens the guided restore point step');
    const picked = qa('#guided-gate [data-guided-tool][aria-pressed="true"]').map(node => node.dataset.guidedTool);
    check(picked.join() === 'hermes,t3code', `the default picks are Hermes and T3 Code: ${picked}`);
    check(!startButton(), 'Start stays hidden before the restore point is saved');
    check(q('#guided-save').disabled, 'Save waits for consent');
    // A rental handed off by its provider takes the same path.
    toHome();
    const rented = {machine: 'rented-a', host: '192.0.2.10', port: 22, user: 'arch', pin: 'SHA256:' + 'B'.repeat(43)};
    const invoice = {phase: 'payment_readiness', machine: 'rented-a', vm_id: 7, payment: {id: 8, vm_id: 7, is_paid: false,
      expires: new Date(Date.now() + 900000).toISOString(), amount: 100000, tax: 0, processing_fee: 0, currency: 'BTC',
      data: {lightning: 'lnbc1000synthetic'}}};
    send(base({procurement: invoice}));
    q('[data-machine-name="rented-a"]').click();
    check(screen() === 'rent-pay', `the order waits for payment, got ${screen()}`);
    send(base({procurement: {phase: 'handed_off', machine: 'rented-a'}, poc_targets: [...base().poc_targets, rented]}));
    check(screen() === 'installing', `the handoff opens the work screen, got ${screen()}`);
    check(visible(q('#guided-gate')), 'the rental’s install saves a restore point first');
    check(!qa('[data-work-machine="rented-a"] [data-m2-start]').some(visible), 'the rental’s Start waits for the restore point');
  },

  // The run is bound to the very point that was approved, by name, also after a lock.
  'point-binding'(kit) {
    const {q, check, send, base, openServer, saveGuided, startButton, startRequest, points, card, trigger, rollBack, answer, restored,
      task, service, toHome} = kit;
    const {point, newer} = fixtures;
    openServer(base(), points([]));
    q('#m2-continue').click();
    saveGuided({name: point.name, replyName: newer.name, listed: [newer, point]});
    check(q('#m11-approve').open && q('#m11-approve-state').textContent.includes('different restore point'),
      'a saved reply for another point stops the setup');
    check(!startButton(), 'Start stays hidden after a reply for another point');
    q('#m11-approve-no').click();
    saveGuided({name: point.name, listed: [newer, point]});
    const start = startButton();
    check(start && !start.disabled, `Start appears once the approved point is saved (dialog ${q('#m11-approve').open}, gate ${
      kit.visible(q('#guided-gate'))}, buttons ${kit.qa('[data-m2-start]').map(node => `${node.checkVisibility()}/${node.disabled}`)})`);
    start.click();
    const started = startRequest();
    check(started?.machine === 'box-a' && started.goal.includes(`Verified restore point ${point.name} (2026-12-22 23:00:05 UTC)`),
      `Start's goal names the approved point: ${String(started?.goal).slice(0, 300)}`);
    // Locked and opened again: the saved goal still names its point, never the newer one.
    send({...base(), state: 'locked'});
    const live = {identity: kit.at('run'), session_state: 'active', bound_set: ['box-a'], goal: {text: started.goal}};
    const paused = task('run', {status: 'paused', goal: started.goal, pause_reason: 'Waiting', completed: [], verification: []});
    openServer(base({sessions: [live], tasks: [paused]}), points([newer, point]), 'installing');
    check(card()?.querySelector('[data-rollback-point]')?.dataset.rollbackPoint === point.name, 'the reopened run keeps its point');
    check(trigger()?.disabled, 'rollback waits for the open work to end');
    // Ended with failed checks: rollback and its retry use the recorded point.
    toHome();
    const failed = task('run', {verdict: 'Handed over with findings', goal: started.goal, ...service(true),
      completed: [kit.exec('hermes --version', 0, 'hermes 1.4.0'), kit.exec('hermes config check', 1, 'broken')]});
    openServer(base({sessions: [{...live, session_state: 'ended'}], tasks: [failed]}), points([newer, point]));
    answer(rollBack(point.name), {settled: 'done', outcome: restored(point.name, 'incomplete'), view: points([newer, point])});
    q('#m11-approve-no').click();
    check(trigger()?.dataset.guidedRollback === point.name, 'the retry targets the recorded point');
    // Without that point on the server there is no shortcut to another one.
    q('#m11-points-refresh').click();
    kit.health();
    answer(kit.ask('list'), {settled: 'done', outcome: {kind: 'listed'}, view: points([newer])});
    check(!trigger() && card()?.querySelector('[data-rollback-unavailable]'), 'no shortcut without the recorded point');
  },

  // Every non-advisory check of each selected tool decides Passed and the ready title.
  'every-check'(kit) {
    const {q, screen, check, send, base, openServer, task, service, exec, passing, verifyPill, points} = kit;
    const live = {identity: 's-v', session_state: 'active', bound_set: ['box-a'], goal: {text: fixtures.guidedGoal}};
    const run = completed => task('v', {start_session: 's-v', verdict: fixtures.delivered, goal: fixtures.guidedGoal, ...service(true), completed});
    openServer(base({sessions: [live], tasks: [run([...passing().slice(0, 4), exec('codex --version', 127, '')])]}), points([fixtures.point]));
    q('#m2-continue').click();
    check(screen() === 'ready', `expected the result screen, got ${screen()}`);
    check(!q('#ready-title').textContent.includes('is ready!') && verifyPill() !== 'Passed',
      `a failed version check is not Passed: ${q('#ready-title').textContent} / ${verifyPill()}`);
    send(base({sessions: [live], tasks: [run(passing().slice(0, 2))]}));
    check(!q('#ready-title').textContent.includes('is ready!') && verifyPill() !== 'Passed', 'selected tools without results are not Passed');
    send(base({sessions: [live], tasks: [run(passing())]}));
    check(q('#ready-title').textContent === 'box-a is ready!' && verifyPill() === 'Passed', `an advisory failure keeps Passed: ${verifyPill()}`);
  },

  // A rollback still running stays pending on every screen that offers it, and its result is
  // collected from the work screen.
  'rollback-recovery'(kit) {
    const {q, check, base, openServer, failedRun, points, rollBack, answer, cardPill, tick, health, ask, restored, screen} = kit;
    const {point, safety} = fixtures;
    openServer(base({tasks: [failedRun('r')]}), points([point]));
    answer(rollBack(point.name), {settled: 'running', view: points([point], {unsettled: `Restore ${point.name}.`})});
    check(cardPill() === 'Rolling back…', `a running rollback is pending, not failed: ${cardPill()}`);
    check(!q('#m11-approve').open, 'the card carries the running rollback');
    q('#m2-continue').click();
    check(['installing', 'ready'].includes(screen()), `expected the work screen, got ${screen()}`);
    check(cardPill() === 'Rolling back…', `the work screen shows it pending: ${cardPill()}`);
    tick(31000);
    health();
    const recover = ask('recover');
    check(recover, 'the work screen reads the open step back');
    answer(recover, {settled: 'done', outcome: restored(point.name, 'verified'),
      view: points([safety, point], {rollback: {name: point.name, safety: safety.name, verdict: {kind: 'verified'}}})});
    check(cardPill() === 'Rolled back · verified', `the collected result replaces pending: ${cardPill()}`);
  },

  // The card shows what the vault recorded: verified answers the failed run and an unreadable result
  // stays stated. A refusal is told in the approval window and leaves the card as it was.
  'rollback-outcome'(kit) {
    const {q, check, send, base, openServer, failedRun, points, rollBack, answer, cardPill, trigger, restored, card, ask, visible, journal: record} = kit;
    const {point, newer, safety} = fixtures;
    const journal = record(restored(point.name, 'verified'));
    openServer(base({tasks: [failedRun('o1')]}), points([point]));
    answer(rollBack(point.name), {settled: 'done', outcome: restored(point.name, 'verified'), view: points([safety, point], journal)});
    check(cardPill() === 'Rolled back · verified' && !trigger(), `a verified rollback is not recommended again: ${cardPill()}`);
    check(q('#m2-machine-live').textContent !== 'Needs attention', 'a verified rollback answers the failed run');
    // The next run saved its own point; the journal of the earlier rollback does not answer it.
    send(base({tasks: [{...failedRun('o2'), goal: fixtures.newerGoal}]}));
    journal.answered = true;
    journal.rollback_at = 2;
    q('#m11-points-refresh').click();
    kit.health();
    answer(ask('list'), {settled: 'done', outcome: {kind: 'listed'}, view: points([newer, safety, point], journal)});
    answer(rollBack(newer.name), {settled: 'done', outcome: {kind: 'refused', reason: {kind: 'no_point'}}, view: points([newer, point], journal)});
    check(q('#m11-approve').open && q('#m11-approve-state').textContent.includes('no longer on the server') &&
      !visible(q('#m11-approve-yes')), 'the window says why it was refused');
    q('#m11-approve-no').click();
    check(cardPill() === 'Action recommended' && trigger()?.dataset.guidedRollback === newer.name && !card().textContent.includes('refused'),
      `the card offers the run's own point again: ${cardPill()}`);
    answer(rollBack(newer.name), {settled: 'done', outcome: {kind: 'failed', why: 'garbled'}, view: points([newer, point], {rollback: {name: newer.name, verdict: null}})});
    q('#m11-approve-no').click();
    check(cardPill() === 'Rollback result unknown', `an unreadable result is stated: ${cardPill()}`);
  },

  // A delivered summary without its checks is not a failure, and other work keeps its own words.
  'historical-evidence'(kit) {
    const {q, check, send, base, openServer, task, points, card, failedRun, verifyPill, screen} = kit;
    const summary = goal => ({summary: true, id: 'h1', revision: 1, start_session: 's-h1', machine: 'box-a', status: 'complete', goal,
      pause_reason: null, verdict: fixtures.delivered, delivered_urls: []});
    openServer(base({tasks: [summary(fixtures.manualGoal)]}), points([fixtures.point]));
    check(!card(), 'a delivered summary is not offered a rollback');
    check(q('#m2-machine-live').textContent !== 'Needs attention', `a delivered summary is not a failure: ${q('#m2-machine-live').textContent}`);
    send(base({tasks: [summary(fixtures.guidedGoal)]}));
    check(!card(), 'a guided summary is not offered a rollback either');
    q('#m2-continue').click();
    check(['installing', 'ready'].includes(screen()) && verifyPill() === 'Checks not recorded', `missing evidence is named: ${verifyPill()}`);
    q('#m4-back').click();
    send(base({tasks: [{...failedRun('h2'), goal: fixtures.manageGoal}]}));
    check(card()?.querySelector('[data-rollback-reason]')?.textContent.startsWith('The tool upgrade finished'), 'an upgrade is called an upgrade');
  },

  // The snapshot's credential scope is told before it is saved, and saving needs consent to it.
  'snapshot-consent'(kit) {
    const {q, check, base, openServer, points, ask, answer, health, touch} = kit;
    openServer(base(), points([]));
    q('#m2-continue').click();
    const disclosure = q('#guided-gate [data-guided-disclosure]')?.textContent ?? '';
    check(disclosure.includes('~/.hermes/.env') && disclosure.includes('API keys'), `the credential scope is told: ${disclosure}`);
    check(!q('#guided-gate').textContent.includes('never read, printed or copied automatically'), 'no promise the snapshot breaks');
    const save = q('#guided-save');
    touch(save, 'Save restore point');
    check(save.disabled, 'Save waits for consent');
    q('[data-guided-consent]').click();
    check(!q('#guided-save').disabled, 'consent enables Save');
    q('#guided-gate [data-guided-tool="claude-code"]').click();
    check(!q('[data-guided-consent]').checked && q('#guided-save').disabled, 'a changed pick asks for consent again');
    q('[data-guided-consent]').click();
    q('#guided-save').click();
    const preview = ask('preview');
    check(preview.ask.want.tools.map(tool => tool.id).join() === 'hermes,claude-code,t3code', 'the snapshot covers the picks');
    answer(preview, {approval: ['Saves a restore point.'], step: {kind: 'snapshot', name: fixtures.point.name, tools: preview.ask.want.tools}});
    check(q('#m11-approve-state').textContent.includes('API keys'), 'the confirmation repeats the credential scope');
    health();
  },

  // A manual Manage tools saves only what the server is proven to run.
  async 'manual-scope'(kit) {
    const {q, check, base, openServer, task, service, passing, points, ask} = kit;
    const proven = task('m', {verdict: fixtures.delivered, goal: fixtures.manualGoal, ...service(true), completed: passing().slice(0, 2)});
    openServer(base({tasks: [proven]}), points([]));
    q('[data-maintenance="bundle"]').click();
    q('#m2-customize button[value="apply"]').click();
    // The dialog's close event comes as its own task.
    await new Promise(resolve => setTimeout(resolve, 50));
    const preview = ask('preview');
    const ids = preview?.ask?.want?.tools?.map(tool => tool.id).join();
    check(ids === 'hermes', `manual Manage tools keeps the proven-tool scope: ${ids}`);
  },

  // The card says what a rollback restores and what it leaves installed.
  'rollback-scope'(kit) {
    const {check, base, openServer, failedRun, points, card} = kit;
    openServer(base({tasks: [failedRun('s')]}), points([fixtures.point]));
    const leaves = card()?.querySelector('[data-rollback-leaves]')?.textContent ?? '';
    check(leaves.includes('stays installed (Codex)'), `a new npm tool is not claimed reversed: ${leaves}`);
    check(!card().textContent.includes('CLI binaries'), 'no promise to restore binaries the point never saved');
  },

  // The card names the point with its full UTC time.
  'full-timestamp'(kit) {
    const {check, base, openServer, failedRun, points, card} = kit;
    openServer(base({tasks: [failedRun('t')]}), points([fixtures.point]));
    const line = card()?.querySelector('[data-rollback-point]')?.textContent ?? '';
    check(line.includes('2026-12-22 23:00:05 UTC') && line.includes(fixtures.point.name), `full time and name: ${line}`);
  },

  // The one-tap card, the restore point card and the server summary each show the one state of a
  // server's latest rollback, in every case.
  'state-vault-replay'(kit) {
    const [before, after] = fixtures.vaultViews;
    const report = kit.base({tasks: [kit.task('1', {goal: fixtures.manualGoal, verdict: fixtures.delivered,
      ...kit.service(true), completed: kit.passing()})]});
    kit.openServer(report, before);
    kit.check(kit.cardPill() === 'Rollback result unknown', 'the actual shortened report still warns');
    kit.send({...report, journal_position: after.position});
    kit.answer(kit.ask('view'), {view: after});
    const line = kit.q('#m11-points-state');
    kit.check(kit.cardPill() === 'Rollback result unknown' && kit.visible(line) && line.textContent.includes('result is unknown') &&
      kit.q('#m2-machine-live').textContent === 'Needs attention', 'later work leaves both warnings');
    line.querySelector('button').click();
    kit.check(!kit.card() && line.textContent.includes('result unknown · attempt 2027-01-15 08:01:39 UTC · marked as handled'),
      'mark the actual journal result');
  },
  'state-interrupted'(kit) {
    const {openServer, base, points, journal, restored, check, q, card, trigger, visible} = kit;
    const {point, safety} = fixtures;
    const failed = restored(point.name, 'incomplete', {verdict: {kind: 'incomplete', reverted: false},
      npm: [{package: 'openclaw', version: '1.2.3', installed: false}]});
    openServer(base(), points([point, safety], {...journal(failed), interrupted: {point: point.name, safety: safety.name}}));
    for (const node of [card(), q('#m11-points-state')]) {
      for (const text of ['Rollback interrupted', 'hermes config check', 'openclaw@1.2.3', 'could not be put back']) {
        check(visible(node) && node.textContent.includes(text), 'interrupted card omits ' + text);
      }
    }
    check(!kit.qa('[data-mark-handled]').some(visible), 'no mark during interruption');
    check(trigger()?.textContent === 'Finish interrupted rollback' && !trigger().disabled && visible(q('#m11-points-finish')), 'finish on both cards');
    kit.relock(base());
    q('[data-machine-name="box-a"]').click();
    kit.answer(kit.ask('view'), {error: 'Unavailable'});
    for (const node of [card(), q('#m11-points-state')]) {
      check(visible(node) && node.textContent.includes('Rollback interrupted') && node.textContent.includes('could not be put back') &&
        node.textContent.includes('openclaw@1.2.3') && !node.querySelector('[data-mark-handled]'), 'interrupted fallback loses details');
    }
  },
  // An attempt that changed nothing is told in its window. The cards keep the recorded result and Undo.
  'state-refused'(kit) {
    const {openServer, base, points, journal, restored, answer, ask, asks, q, health, visible, check, card, cardPill, send, tick} = kit;
    const {point, older, safety} = fixtures;
    const list = [point, older, safety];
    const at = (position, rollback_at) => points(list, {...journal(restored(older.name, 'verified')), position, rollback_at});
    const request = () => {
      q(`[data-rollback="${point.name}"]`).click();
      answer(ask('preview'), {approval: ['Restore'], step: {kind: 'restore', name: point.name}});
      q('#m11-approve-yes').click();
      health();
      return ask('run');
    };
    const told = (words, read = true) => {
      check(q('#m11-approve').open && q('#m11-approve-state').textContent.includes(words) && !visible(q('#m11-approve-yes')) &&
        q('#m11-approve-no').textContent === 'Close', `the window says ${q('#m11-approve-state').textContent}`);
      q('#m11-approve-no').click();
      check(!q('#m11-approve').open, 'the window closes');
      for (const node of [card(), q('#m11-points-state')]) {
        check(node.textContent.includes('Rolled back · verified') && !node.textContent.includes(words), 'the cards keep the result: ' + node.textContent);
      }
      check(visible(q('#m11-points-undo')) === read && !q('#m11-points-undo').disabled, 'Undo while the view is ' + (read ? 'read' : 'missing'));
    };
    const overtake = view => {
      const count = asks('view').length;
      send({...base(), held: [{id: 'held', kind: 'step', machine: 'box-a'}]});
      send(base());
      check(asks('view').length > count, 'a separate read is in flight');
      answer(ask('view'), {view});
    };
    const refused = {settled: 'done', outcome: {kind: 'refused', reason: {kind: 'no_point'}}};
    const gone = 'no longer on the server';
    openServer(base(), at(1, 1));
    answer(request(), {...refused, view: at(4, 1)});
    told(gone);
    // Another rollback finished first: before the reply, or after it but read earlier.
    let run = request();
    overtake(at(10, 10));
    check(cardPill() === 'Rolled back · verified' && q('#m11-approve').open, 'another result closed this window');
    answer(run, {...refused, view: at(12, 10)});
    told(gone);
    run = request();
    overtake(at(20, 19));
    answer(run, {...refused, view: at(15, 10)});
    told(gone);
    // An error without a view, a reply that is not final, and no reply at all.
    run = request();
    overtake(at(24, 23));
    answer(run, {error: 'Read this server’s restore points again before changing it.'});
    told('restore points again before changing it', false);
    tick(16000);
    answer(ask('view'), {view: at(25, 23)});
    answer(request(), {settled: 'waiting', error: 'No answer yet.', view: at(26, 23)});
    told('No answer yet.');
    answer(request(), {settled: 'not_run', view: at(27, 23)});
    told('The rollback did not run, so nothing was changed.');
    request();
    tick(401000);
    answer(ask('view'), {view: at(28, 23)});
    told('No answer came back.');
    const views = asks('view').length;
    tick(401000);
    check(asks('view').length === views && !card().textContent.includes('Rolling back…'), 'the page still waits for a lost attempt');
    check(q('#m11-points-prune').hidden, 'control: nothing to delete');
    answer(request(), {settled: 'done', outcome: {kind: 'refused', reason: {kind: 'low_disk', free_kib: 1024}}, view: at(30, 23)});
    told('Delete old restore points to make room');
    check(visible(q('#m11-points-prune')), 'no way to make room');
    q('#m11-points-undo').click();
    check(ask('preview').ask.want.name === safety.name, 'Undo targets the verified safety point');
  },
  // The reason a rollback's result could not be collected stays on its cards until the step settles.
  'state-collect-reason'(kit) {
    const {openServer, base, points, journal, restored, answer, ask, q, health, check, card, cardPill, tick} = kit;
    const {point, safety} = fixtures;
    const open = points([point, safety], {unsettled: `Restore ${point.name}.`});
    openServer(base(), open);
    const why = 'The server’s host key does not match.';
    const shown = () => [card(), q('#m11-points-state')].map(node => node.textContent.includes(why));
    for (const reply of [{error: why}, {settled: 'not_run', error: why}]) {
      tick(300000);
      health();
      answer(ask('recover'), {...reply, view: open});
      check(cardPill() === 'Rolling back…' && shown().every(Boolean), 'the reason is missing: ' + card().textContent);
    }
    tick(300000);
    health();
    answer(ask('recover'), {settled: 'done', outcome: {kind: 'refused', reason: {kind: 'no_point'}},
      view: {...open, position: 30, unsettled: null, unsettled_rollback: null}});
    check(q('#m11-approve').open && q('#m11-approve-state').textContent.includes('no longer on the server'), 'the refusal is not told');
    q('#m11-approve-no').click();
    check(![card(), q('#m11-points-state')].some(node => kit.visible(node) && node.textContent.includes(why)), 'an old reason outlived its step');
    openServer(base(), {...open, position: 31});
    tick(300000);
    health();
    answer(ask('recover'), {error: why, view: {...open, position: 31}});
    tick(61000);
    kit.send(base({journal_position: 40}));
    answer(ask('view'), {view: {...points([point, safety], journal(restored(point.name, 'verified'))), position: 40, rollback_at: 39}});
    check(cardPill() === 'Rolled back · verified' && !shown().some(Boolean), 'an old reason joined the new result');
    // An unrelated record keeps the reason. One view can also show the first step settled and another open.
    kit.send({...base(), state: 'locked'});
    openServer(base(), {...open, position: 41});
    tick(300000);
    health();
    answer(ask('recover'), {error: why, view: {...open, position: 41}});
    kit.send(base({journal_position: 45}));
    answer(ask('view'), {view: {...open, position: 45}});
    check(shown().every(Boolean), 'an unrelated record dropped the reason');
    kit.send(base({journal_position: 50}));
    answer(ask('view'), {view: {...open, position: 50, unsettled_rollback: safety.name}});
    check(cardPill() === 'Rolling back…' && !shown().some(Boolean), 'an old reason joined another rollback');
  },
  // Health read since the last recorded result survives a reload. A failed read waits a minute.
  'state-health-kept'(kit) {
    const {base, send, task, passing, service, openServer, points, journal, restored, q, check, posted, answer, asks, listed, relock, health, tick} = kit;
    const {point} = fixtures;
    const report = base({tasks: [task('1', {goal: fixtures.manualGoal, verdict: fixtures.delivered, ...service(true), completed: passing()})]});
    const view = {...points([point], journal(restored(point.name, 'verified'))), answered: true};
    openServer(report, view);
    health();
    check(q('#m2-machine-live').textContent === 'Healthy', 'control: ' + q('#m2-machine-live').textContent);
    relock(report);
    answer(asks('view').at(-1), {view});
    check(listed() === 'Healthy', 'a reload dropped a valid reading: ' + listed());
    relock(report);
    answer(asks('view').at(-1), {view: {...view, position: 9, rollback_at: 8}});
    check(listed() === 'Health not checked', 'a reading from before a new result counted: ' + listed());
    const reads = () => posted().map(item => item?.server_health).filter(Boolean);
    const fail = () => kit.message({server_health: {generation: '1', request: reads().at(-1).request, error: 'Unreachable.'}});
    fail();
    fail();
    const count = reads().length;
    for (const step of [16000, 16000]) {
      tick(step);
      send(report);
    }
    check(reads().length === count, 'a failing read repeats within the minute');
    tick(31000);
    send(report);
    check(reads().length === count + 1, 'a failing read is tried again after a minute');
  },
  // The vault refuses every change until the required listing is read, and only the listing is offered.
  // The saved reply of guided setup can arrive after a view that already lists the point.
  'late-save'(kit) {
    const {q, check, base, send, openServer, points, ask, asks, answer, health, startButton} = kit;
    const {point} = fixtures;
    const step = {kind: 'snapshot', name: point.name};
    const overtake = view => {
      const count = asks('view').length;
      send({...base(), held: [{id: 'held', kind: 'step', machine: 'box-a'}]});
      send(base());
      check(asks('view').length > count, 'a separate read is in flight');
      answer(ask('view'), {view});
    };
    openServer(base(), points([]));
    q('#m2-continue').click();
    q('[data-guided-consent]').click();
    q('#guided-save').click();
    overtake(points([], {position: 20}));
    answer(ask('preview'), {approval: ['Saves a restore point.'], step, view: points([], {position: 10})});
    check(q('#m11-approve').open && !q('#m11-approve-yes').disabled, 'a late preview closed its own dialog');
    q('#m11-approve-yes').click();
    health();
    overtake(points([point], {position: 30}));
    answer(ask('run'), {settled: 'done', outcome: {kind: 'saved', verified: true, name: point.name, bytes: 4096, files: 3},
      view: points([point], {position: 25})});
    check(!q('#m11-approve').open && startButton() && !startButton().disabled, 'a late save left setup without its point');
  },
  // A large copy outlives the first answer: the window waits for its real end, and setup goes on with it.
  'slow-save'(kit) {
    const {q, check, base, openServer, points, ask, asks, answer, health, tick, startButton} = kit;
    const {point} = fixtures;
    openServer(base(), points([]));
    q('#m2-continue').click();
    q('[data-guided-consent]').click();
    q('#guided-save').click();
    answer(ask('preview'), {approval: ['Saves a restore point.'], step: {kind: 'snapshot', name: point.name}});
    q('#m11-approve-yes').click();
    health();
    const open = () => points([], {unsettled: 'Save a point.'});
    let request = ask('run');
    for (const reply of [{settled: 'running'}, {settled: 'running'}, {settled: 'waiting', error: 'The server did not answer.'}]) {
      answer(request, {...reply, view: open()});
      const text = q('#m11-approve-state').textContent;
      check(q('#m11-approve').open && text.startsWith('Still saving on the server') && !q('#m11-approve-yes').hidden, `a slow save reads as a failure: ${text}`);
      const before = asks('recover').length;
      tick(16000);
      health();
      check(asks('recover').length === before + 1, 'the save is read back');
      request = ask('recover');
    }
    answer(request, {settled: 'done', outcome: {kind: 'saved', verified: true, name: point.name, bytes: 4096, files: 3}, view: points([point])});
    check(!q('#m11-approve').open && startButton() && !startButton().disabled, 'setup goes on with the slow save');
  },
  // The connection goes right after Save: the window follows that save, and can be closed.
  'lost-save'(kit) {
    const {q, check, base, openServer, points, ask, answer, health, tick, startButton} = kit;
    const {point} = fixtures;
    openServer(base(), points([]));
    q('#m2-continue').click();
    q('[data-guided-consent]').click();
    q('#guided-save').click();
    answer(ask('preview'), {approval: ['Saves a restore point.'], step: {kind: 'snapshot', name: point.name}});
    q('#m11-approve-yes').click();
    check(q('#m11-approve-no').textContent === 'Close' && !q('#m11-approve-no').disabled, 'the window can be closed from the start');
    health();
    answer(ask('run'), {settled: 'waiting', error: 'The server did not answer.', view: points([], {unsettled: 'Save a point.'})});
    const text = q('#m11-approve-state').textContent;
    check(q('#m11-approve').open && text.startsWith('The server did not answer. The save may still be running'), `the reason of the answer is shown: ${text}`);
    check(q('#m11-approve-no').textContent === 'Close' && !q('#m11-approve-no').disabled, 'the window can be closed');
    tick(16000);
    health();
    answer(ask('recover'), {settled: 'done', outcome: {kind: 'saved', verified: true, name: point.name, bytes: 4096, files: 3}, view: points([point])});
    check(!q('#m11-approve').open && startButton() && !startButton().disabled, 'setup goes on with the save that was followed');
  },
  // The server answers with another host key while a save is followed: the window says so and stops.
  'save-host-key'(kit) {
    const {q, check, base, openServer, points, ask, asks, answer, health, tick, visible} = kit;
    const {point} = fixtures;
    openServer(base(), points([]));
    q('#m2-continue').click();
    q('[data-guided-consent]').click();
    q('#guided-save').click();
    answer(ask('preview'), {approval: ['Saves a restore point.'], step: {kind: 'snapshot', name: point.name}});
    q('#m11-approve-yes').click();
    health();
    const open = () => points([], {unsettled: 'Save a point.'});
    answer(ask('run'), {settled: 'running', view: open()});
    tick(16000);
    health();
    const error = fixtures.hostKeyLater;
    answer(ask('recover'), {settled: 'waiting', error, host_key: true, view: open()});
    check(q('#m11-approve').open && q('#m11-approve-state').textContent === error && !visible(q('#m11-approve-yes')), `the changed key is told: ${q('#m11-approve-state').textContent}`);
    const before = asks('recover').length;
    tick(16000);
    health();
    check(asks('recover').length === before, 'the save is no longer followed');
    q('#m11-approve-no').click();
    check(!q('#m11-approve').open, 'the window closes');
  },
  // The point is gone in a newer view than the saved reply: setup asks for another save.
  'late-save-gone'(kit) {
    const {q, check, base, send, openServer, points, ask, answer, health, startButton} = kit;
    const {point} = fixtures;
    openServer(base(), points([]));
    q('#m2-continue').click();
    q('[data-guided-consent]').click();
    q('#guided-save').click();
    answer(ask('preview'), {approval: ['Saves a restore point.'], step: {kind: 'snapshot', name: point.name}});
    q('#m11-approve-yes').click();
    health();
    send({...base(), held: [{id: 'held', kind: 'step', machine: 'box-a'}]});
    send(base());
    answer(ask('view'), {view: points([], {position: 30})});
    answer(ask('run'), {settled: 'done', outcome: {kind: 'saved', verified: true, name: point.name, bytes: 4096, files: 3},
      view: points([point], {position: 25})});
    check(!startButton() && q('#m11-approve-state').textContent.includes('not on the server’s list'), 'setup starts without its restore point');
  },
  // A record about another server leaves this one's result alone, also when the read fails.
  'state-stale-verified'(kit) {
    const {q, check, base, send, openServer, points, journal, restored, ask, answer, cardPill, trigger} = kit;
    const {point} = fixtures;
    openServer(base(), points([point], journal(restored(point.name, 'verified'))));
    kit.health();
    const kept = when => check(cardPill() === 'Rolled back · verified' && !trigger() &&
      q('#m11-points-state').textContent.includes('Rolled back · verified'), `${when}: ${cardPill()}`);
    send(base({journal_position: 9}));
    kept('while the view is read');
    check(q('#m2-machine-live').textContent === 'Checking…', 'status before the view: ' + q('#m2-machine-live').textContent);
    answer(ask('view'), {error: 'The app is busy.'});
    kept('after a failed read');
    check(q('#m2-machine-live').textContent === 'Could not read status', 'status after a failed read: ' + q('#m2-machine-live').textContent);
  },
  // A rollback followed on the cards ends refused while another window is open or another server is shown.
  'state-refused-later'(kit) {
    const {q, check, base, send, openServer, points, ask, asks, answer, health, tick, rollBack, setGeneration, failedRun, task, service, passing, toHome} = kit;
    const {point} = fixtures;
    const [box] = base().poc_targets;
    const report = tasks => base({poc_targets: [box, {...box, machine: 'box-b'}], tasks});
    const dialog = q('#m11-approve');
    const refused = {settled: 'done', outcome: {kind: 'refused', reason: {kind: 'no_point'}}};
    const open = () => points([point], {unsettled: `Restore ${point.name}.`});
    const recover = () => {
      tick(300000);
      health();
      return ask('recover');
    };
    const told = when => {
      check(dialog.open && q('#m11-approve-state').textContent.includes('no longer on the server'), `${when}: the refusal is not told`);
      q('#m11-approve-no').click();
      check(!dialog.open, `${when}: the window does not close`);
    };
    // The worker is replaced: its window waits to be closed first.
    openServer(report([failedRun('1')]), points([point]));
    rollBack(point.name);
    setGeneration('2');
    send(report([failedRun('1')]));
    health();
    answer(asks('view').filter(item => item.machine === 'box-a').at(-1), {view: open()});
    check(dialog.open && q('#m11-approve-state').textContent.startsWith('The app reopened.'), 'control: the first window');
    answer(recover(), {...refused, view: points([point])});
    check(q('#m11-approve-state').textContent.startsWith('The app reopened.'), 'the first window changed under the reader');
    q('#m11-approve-no').click();
    // The browser froze the page meanwhile: the unread refusal stays.
    setGeneration('3');
    send(report([failedRun('1')]));
    health();
    told('after another notice');
    // Manage tools is open.
    send({...base(), state: 'locked'});
    openServer(report([task('1', {goal: fixtures.manualGoal, verdict: fixtures.delivered, ...service(true), completed: passing()})]), open());
    const asked = recover();
    q('[data-maintenance="bundle"]').click();
    check(q('#m2-customize').open, 'control: Manage tools is open');
    answer(asked, {...refused, view: points([point])});
    check(!dialog.open, 'a refusal opens over Manage tools');
    q('#m2-customize').close();
    tick(5000);
    told('after Manage tools');
    // Another server is on screen.
    send({...base(), state: 'locked'});
    openServer(report([failedRun('1')]), open());
    const away = recover();
    toHome();
    q('[data-machine-name="box-b"]').click();
    answer(away, {...refused, view: points([point])});
    check(!dialog.open, 'a refusal opens on another server');
    toHome();
    q('[data-machine-name="box-a"]').click();
    told('back on its server');
    // The connection fails once the vault holds the rollback open: the cards follow it and say why.
    send({...base(), state: 'locked'});
    openServer(report([failedRun('1')]), points([point]));
    answer(rollBack(point.name), {settled: 'waiting', error: 'The server did not answer.', view: open()});
    check(!dialog.open && kit.cardPill() === 'Rolling back…' && kit.card().textContent.includes('The server did not answer.'), 'the cards do not follow the open rollback');
  },
  // A long list names only the newest points: a saved one that it leaves out is still there.
  'long-list'(kit) {
    const {q, check, base, send, openServer, points, ask, answer, saveGuided, startButton, visible} = kit;
    const {point} = fixtures;
    const newest = Array.from({length: 12}, (_, i) => ({...fixtures.newer, name: `20261224T0100${String(59 - i)}Z-0badf00d`}));
    const cut = (list = newest) => points(list, {more: 1});
    const read = view => {
      send(base({journal_position: view.position}));
      answer(ask('view'), {view});
    };
    openServer(base(), points([]));
    q('#m2-continue').click();
    saveGuided();
    read(cut());
    check(startButton() && !startButton().disabled, 'a long list dropped the saved point');
    // The list names the point and says that it can no longer be used.
    read(cut([...newest.slice(1), {...point, verified: false}]));
    check(!startButton() && visible(q('#guided-save')), 'setup starts with a damaged point from a long list');
    // The vault can use only a listed point: a save under an earlier clock, left out of the list, does not start setup.
    const again = '20260101T000000Z-c10cbac0';
    q('#guided-save').click();
    answer(ask('preview'), {approval: ['Saves a restore point.'], step: {kind: 'snapshot', name: again}});
    q('#m11-approve-yes').click();
    kit.health();
    answer(ask('run'), {settled: 'done', outcome: {kind: 'saved', verified: true, name: again, bytes: 4096, files: 3}, view: cut()});
    check(q('#m11-approve').open && q('#m11-approve-state').textContent.includes('not on the server’s list'), 'a save outside a long list is not explained');
    q('#m11-approve-no').click();
    check(!startButton(), 'setup starts with a point that the vault did not list');
  },
  // The saved point disappears before Start: setup asks for another one.
  'saved-point-lost'(kit) {
    const {q, check, base, send, openServer, points, ask, answer, saveGuided, startButton, visible} = kit;
    openServer(base(), points([]));
    q('#m2-continue').click();
    saveGuided();
    check(startButton() && !startButton().disabled, 'control: setup can start');
    const lost = points([fixtures.older]);
    send(base({journal_position: lost.position}));
    answer(ask('view'), {view: lost});
    check(!startButton() && visible(q('#guided-save')) && q('#guided-gate').textContent.includes('no longer on the server'),
      'setup starts without its restore point');
    saveGuided();
    check(startButton() && !startButton().disabled, 'a new save opens setup again');
  },
  // Open work names itself in the server status. The cards keep the warning, and the status shows it afterwards.
  'state-working'(kit) {
    const {q, check, base, send, openServer, points, journal, restored, task, card, listed, toHome} = kit;
    const {point} = fixtures;
    const view = points([point], journal(restored(point.name, 'partial')));
    const live = {identity: 's-10', session_state: 'active', bound_set: ['box-a'], goal: {text: fixtures.manualGoal}};
    const work = {goal: fixtures.manualGoal, completed: [], verification: []};
    openServer(base({sessions: [live], tasks: [task('1', {...work, status: 'running'})]}), view, 'installing');
    check(card()?.textContent.includes('Rollback partial'), 'open work hides the warning on its card');
    q('#m4-back').click();
    check(kit.visible(q('#m11-points-state')) && q('#m11-points-state').textContent.includes('Rollback partial'),
      'open work hides the warning on the restore point card: ' + kit.screen());
    toHome();
    check(listed() === 'Working', 'status during work: ' + listed());
    send(base({sessions: [{...live, session_state: 'ended'}], tasks: [task('1', {...work, verdict: fixtures.delivered})]}));
    check(listed() === 'Needs attention', 'the warning did not come back: ' + listed());
  },
  async 'state-relist-undo'(kit) {
    const {base, openServer, points, journal, restored, check, q, qa, visible} = kit;
    const {point, safety} = fixtures;
    openServer(base(), points([point, safety], {...journal(restored(point.name, 'verified')), relist: true}));
    const buttons = [q('#m11-points-undo'), q('#m11-points-save'), ...qa('#m11-points-list [data-rollback]')];
    check(visible(buttons[0]) && buttons.every(button => button.disabled), 'a change is offered before the listing');
    check(!q('#m11-points-refresh').disabled, 'the listing itself is withheld');
    kit.send({...base(), state: 'locked'});
    openServer(base(), points([], {relist: true}));
    q('#m2-continue').click();
    q('[data-guided-consent]').click();
    check(q('#guided-save').disabled, 'guided setup offers a save before the listing');
    kit.tick(31000);
    kit.health();
    kit.answer(kit.ask('list'), {settled: 'done', outcome: {kind: 'listed'}, view: points([])});
    check(!q('#guided-save').disabled, 'guided setup stays blocked after the listing');
    const proven = kit.task('m', {verdict: fixtures.delivered, goal: fixtures.manualGoal, ...kit.service(true), completed: kit.passing().slice(0, 2)});
    kit.send({...base(), state: 'locked'});
    openServer(base({tasks: [proven]}), points([], {relist: true}));
    q('[data-maintenance="bundle"]').click();
    q('#m2-customize button[value="apply"]').click();
    // The dialog's close event comes as its own task.
    await new Promise(resolve => setTimeout(resolve, 50));
    const wait = 'Wait for the current restore point check';
    check(!q('#m11-approve').open && q('#m11-points-state').textContent.includes(wait), 'Manage tools asks for a save before the listing');
  },
  'state-marked'(kit) {
    const {base, openServer, points, journal, restored, check, card, cardPill, q, visible, send, ask, answer, task, service, passing} = kit;
    const {point, safety} = fixtures;
    const report = base({tasks: [task('1', {goal: fixtures.manualGoal, verdict: fixtures.delivered, ...service(true), completed: passing()})]});
    const result = points([point, safety], journal(restored(point.name, 'partial')));
    const buttons = () => kit.qa('[data-mark-handled]').filter(visible);
    const line = () => q('#m11-points-state');
    const reload = (data, view) => {
      send({...base(), state: 'locked'});
      openServer(data, view);
    };
    const marked = (status = 'Health not checked') => {
      check(!card() && !buttons().length && visible(line()) && !line().querySelector('.pill') &&
        line().textContent.includes('Rollback partial · attempt 2026-12-23 02:00:00 UTC · marked as handled') &&
        q('#m2-machine-live').textContent === status, 'mark only the dated result: ' + line().textContent);
    };
    openServer(report, result);
    const old = buttons()[0];
    check(buttons().length === 2 && buttons().every(button => button.textContent === 'Mark as handled'), 'one button on each card');
    for (const node of [card(), line()]) check(node.textContent.includes('roll back again, then mark'), 'missing next step');
    send({...report, journal_position: 8});
    check(!buttons().length, 'cached view allowed marking');
    old.click();
    answer(ask('view'), {error: 'Unavailable'});
    check(!buttons().length && cardPill() === 'Rollback partial', 'stale tap hid the warning');
    kit.tick(16000);
    answer(ask('view'), {view: {...result, position: 8}});
    card().querySelector('[data-mark-handled]').click();
    marked();
    check(visible(q('#m11-points-undo')), 'mark keeps Undo');
    // Opening the server again reads its health after the mark.
    reload(report, {...result, position: 9});
    marked('Healthy');
    for (const at of [12, 1]) {
      send({...report, journal_position: at + 20});
      answer(ask('view'), {view: {...result, position: at === 12 ? 32 : 40, rollback_at: at}});
      check(buttons().length === 2 && cardPill() === 'Rollback partial', 'different position hidden: ' + at);
      if (at === 12) {
        old.click();
        check(buttons().length === 2, 'old button marked a different result');
        line().querySelector('button').click();
        marked();
        reload(report, {...result, position: 15, rollback_at: 12});
      }
    }
    line().querySelector('button').click();
    const [box] = report.poc_targets;
    send({...report, poc_targets: [box, {...box, machine: 'box-b'}]});
    answer(ask('view'), {view: result});
    kit.toHome();
    q('[data-machine-name="box-b"]').click();
    check(cardPill() === 'Rollback partial' && buttons().length === 2, 'mark leaked to another server');
    reload({...report, vault: 'B'.repeat(22)}, result);
    check(buttons().length === 2, 'mark leaked to another vault');
    buttons()[0].click();
    marked();
    send({...base(), state: 'locked'});
    localStorage.removeItem('farseed-servers');
    openServer({...report, vault: 'B'.repeat(22)}, result);
    check(buttons().length === 2, 'lost preferences must restore the warning');
    q('#m11-check-now').click();
    kit.health(false);
    buttons()[0].click();
    kit.health(false);
    check(q('#m2-machine-live').textContent === 'Needs attention', 'mark hid a stopped service');
    reload(base({tasks: [kit.failedRun('1')]}), result);
    buttons()[0].click();
    check(q('#m2-machine-live').textContent === 'Needs attention' && cardPill() === 'Action recommended', 'mark cleared failed tool checks');
    reload(report, points([], journal(restored(point.name, 'verified'))));
    check(!buttons().length, 'verified result offers marking');
  },
  'state-mark-health'(kit) {
    const {base, task, passing, service, openServer, points, journal, restored, q, check, health, posted, send, answer, ask} = kit;
    const {point} = fixtures;
    const report = base({tasks: [task('1', {goal: fixtures.manualGoal, verdict: fixtures.delivered, ...service(true), completed: passing()})]});
    const status = () => q('#m2-machine-live').textContent;
    const reads = () => posted().filter(m => m.server_health).length;
    openServer(report, points([point]));
    check(status() === 'Healthy', 'control reading');
    const count = reads();
    send({...report, journal_position: 2});
    answer(ask('view'), {view: points([point], journal(restored(point.name, 'partial')))});
    const refreshed = reads() > count;
    health();
    q('#m11-check-now').click();
    q('#m11-points-state button').click();
    check(status() === 'Health not checked', 'mark reused old health: ' + status());
    check(refreshed, 'new result did not trigger a read');
    health();
    check(status() === 'Health not checked', 'late pre-mark reply counted');
    health();
    check(status() === 'Healthy', 'a new reading should count');
  },
  'state-mark-list'(kit) {
    const {base, openServer, points, journal, restored, check, card, q, send, answer, ask, tick, health, visible} = kit;
    const {point, safety} = fixtures;
    const view = points([point], journal(restored(point.name, null, {verdict: null})));
    openServer(base(), {...view, unsettled: 'Save a point.'});
    const waiting = text => [card(), q('#m11-points-state')].every(node =>
      visible(node) && !node.querySelector('[data-mark-handled]') && node.textContent.includes(text));
    const open = waiting('last step');
    send(base({journal_position: 2}));
    answer(ask('view'), {view: {...view, position: 2, relist: true}});
    check(waiting('restore point list'), 'mark offered before the listing');
    check(open, 'mark offered during another open step');
    send(base({journal_position: 3}));
    answer(ask('view'), {view: {...view, position: 3}});
    const marks = () => kit.qa('[data-mark-handled]').filter(visible);
    check(marks().length === 2, 'control: the mark is offered');
    const kept = marks()[0];
    q('#m11-points-refresh').click();
    check(!marks().length, 'mark offered while a listing is on its way');
    kept.click();
    check(q('#m11-points-state').textContent.includes('Rollback result unknown'), 'an old button marked during the listing');
    health();
    answer(ask('list'), {settled: 'done', outcome: {kind: 'listed'}, view: {...view, position: 4}});
    send(base({journal_position: 4}));
    send(base({journal_position: 5}));
    answer(ask('view'), {view: {...view, position: 5, relist: true}});
    tick(31000);
    health();
    answer(ask('list'), {settled: 'done', outcome: {kind: 'listed'},
      view: {...view, position: 6, interrupted: {point: point.name, safety: safety.name}}});
    check(waiting('Finish it') && visible(q('#m11-points-finish')), 'interruption must be finished first');
  },
  'state-legacy-queue'(kit) {
    const {send, base, openServer, points, posted, check, q, visible, cardPill, answer, ask} = kit;
    const {point} = fixtures;
    const held = [{id: '1', kind: 'step', machine: 'box-a', rollback: point.name, lines: ['Restore ' + point.name]}];
    openServer(base(), points([point]));
    const reconciling = base({held, lifecycle_state: 'reconciling'});
    send(reconciling);
    check(posted().some(m => m.held?.ask.kind === 'release'), 'release was attempted');
    send(reconciling);
    const cancel = q('#m12-held button');
    check(visible(cancel) && !cancel.disabled && cancel.textContent === 'Cancel', 'refused release hid Cancel');
    cancel.click();
    check(posted().some(m => m.held?.ask.kind === 'cancel' && m.held.ask.id === '1'), 'cancel the queued tap');
    send(base());
    answer(ask('view'), {view: points([point])});
    check(!cardPill() && !visible(q('#m12-held')), 'cancellation invented a result');
    send(base({held: [{...held[0], id: '2'}]}));
    check(!cardPill(), 'release alone is not a pending rollback');
    send(base());
    answer(ask('view'), {view: points([point], {unsettled: 'Restore ' + point.name + '.'})});
    check(cardPill() === 'Rolling back…', 'follow the open step in the vault');
  },
  // The record of an earlier failure stays on both cards while another rollback is open.
  'state-retry-details'(kit) {
    const {base, openServer, points, journal, restored, answer, check, q, card, rollBack, visible} = kit;
    const {point} = fixtures;
    const record = journal(restored(point.name, 'incomplete'));
    openServer(base(), points([point], record));
    answer(rollBack(point.name), {settled: 'running', view: points([point], {...record, rollback_at: 1, unsettled: `Restore ${point.name}.`})});
    for (const node of [card(), q('#m11-points-state')]) {
      check(visible(node) && node.textContent.includes('Rolling back…') && node.textContent.includes('hermes config check') &&
        !node.querySelector('[data-mark-handled]'), 'the open rollback hides the failure or allows marking: ' + node.textContent);
    }
  },
  'state-work-refresh'(kit) {
    const {base, openServer, points, send, asks, ask, answer, tick, check, task, passing, service, q} = kit;
    const run = task('1', {goal: fixtures.manualGoal, verdict: fixtures.delivered, ...service(true), completed: passing()});
    const report = base({tasks: [run]});
    openServer(report, points([]));
    const session = {identity: run.start_session, session_state: 'active', bound_set: ['box-a'], goal: {text: run.goal}};
    send({...report, sessions: [session], journal_position: 5});
    answer(ask('view'), {error: 'Read failed.'});
    const before = asks('view').length;
    tick(16000);
    check(asks('view').length === before + 1, 'view retry blocked by open work');
    answer(ask('view'), {view: points([], {position: 5})});
    check(q('#m2-machine-live').textContent === 'Healthy', 'status returns after refresh');
  },
  'state-stale-healthy'(kit) {
    const {base, task, service, passing, openServer, points, send, q, ask, answer, check, listed, toHome} = kit;
    const report = base({tasks: [task('1', {verdict: fixtures.delivered, goal: fixtures.manualGoal, ...service(true), completed: passing()})]});
    openServer(report, points([]));
    const status = () => q('#m2-machine-live').textContent;
    check(status() === 'Healthy', 'healthy control');
    send({...report, journal_position: 5});
    const stale = status();
    answer(ask('view'), {error: 'Read failed.'});
    const failed = status();
    toHome();
    check(stale === 'Checking…' && [failed, listed()].every(text => text === 'Could not read status'), `cached, failed, list: ${stale}, ${failed}, ${listed()}`);
    kit.tick(16000);
    check(listed() === 'Checking…', 'retry in flight');
    kit.tick(31000);
    check(listed() === 'Could not read status', 'silent timeout should leave Checking');
    kit.tick(16000);
    answer(ask('view'), {view: points([], {position: 5})});
    check(listed() === 'Healthy', 'retry after a timeout');
  },
  // A late answer about an earlier rollback says nothing about the one that is open now.
  'state-late-recovery'(kit) {
    const {base, openServer, points, send, tick, health, ask, answer, check, cardPill} = kit;
    const unsettled = name => points([], {unsettled: 'Restore ' + name + '.'});
    const report = base();
    openServer(report, unsettled(fixtures.older.name));
    tick(30000);
    health();
    const recovery = ask('recover');
    const refusal = points([]);
    send({...report, held: [{id: '1', kind: 'step', machine: 'box-a'}]});
    send(report);
    answer(ask('view'), {view: unsettled(fixtures.point.name)});
    answer(recovery, {settled: 'done', outcome: {kind: 'refused', reason: {kind: 'no_point'}}, view: refusal});
    check(cardPill() === 'Rolling back…' && kit.card().textContent.includes(fixtures.point.name), 'late recovery says ' + cardPill());
    check(!kit.q('#m11-approve').open, 'a late refusal opens a window over a newer rollback');
  },
  'state-offline'(kit) {
    const {q, base, failedRun, openServer, points, trigger, answer, ask, asks, posted, check} = kit;
    const {point} = fixtures;
    const online = value => {
      Object.defineProperty(navigator, 'onLine', {configurable: true, value});
      dispatchEvent(new Event(value ? 'online' : 'offline'));
    };
    openServer(base({tasks: [failedRun('1')]}), points([point]));
    trigger().click();
    answer(ask('preview'), {approval: ['Restore'], step: {kind: 'restore', name: point.name}});
    online(false);
    const yes = q('#m11-approve-yes');
    check(yes.disabled && /needs a connection.*server.*change/i.test(q('#m11-approve-state').textContent), 'offline approval or no reason');
    yes.dispatchEvent(new Event('click'));
    check(!posted().some(m => m.held) && !ask('run') && q('#m11-approve').open, 'offline tap escaped');
    online(true);
    check(!yes.disabled && !ask('run'), 'return needs an explicit tap');
    yes.click();
    check(asks('preview').length === 1 && asks('run').length === 1 && ask('run').ask.step.name === point.name, 'reuse the approved preview');
  },
  'state-unavailable'(kit) {
    const {base, failedRun, relock, q, card, answer, ask, tick, check} = kit;
    relock(base({tasks: [failedRun('1')]}));
    q('[data-machine-name="box-a"]').click();
    const reading = () => card()?.textContent.includes('Reading this server’s restore points…');
    check(reading(), 'read in flight');
    answer(ask('view'), {error: 'Unavailable'});
    check(!reading() && card()?.textContent.includes('could not be read'), 'failed read still in progress');
    tick(16000);
    check(reading(), 'read retry in flight');
  },
  'state-one-tap-card'(kit) {
    kit.eachRollback(expected => kit.misread(kit.cardPill(), kit.card()?.textContent ?? '', expected));
  },
  'state-restore-point-card'(kit) {
    const line = kit.q('#m11-points-state');
    kit.eachRollback(expected => !kit.visible(line) ? 'hidden' :
      kit.misread(line.querySelector('.pill')?.textContent, line.textContent, expected));
  },
  'state-server-summary'(kit) {
    const {q, eachRollback, toHome, listed} = kit;
    eachRollback(expected => {
      const page = q('#m2-machine-live').textContent;
      toHome();
      const list = listed();
      q('[data-machine-name="box-a"]').click();
      return page === expected.status && list === expected.status ? '' : `says ${page} / ${list}`;
    });
  },

  // Two servers keep their own rollback, and its own point.
  'state-two-servers'(kit) {
    const {q, check, base, openServer, failedRun, points, asks, answer, journal, restored, cardPill, card, toHome} = kit;
    const {point, older, safety} = fixtures;
    const [box] = base().poc_targets;
    openServer(base({poc_targets: [box, {...box, machine: 'box-b'}], tasks: [failedRun('1'), {...failedRun('2'), machine: 'box-b'}]}),
      points([safety, point, older], journal(restored(older.name, 'verified'))));
    answer(asks('view').filter(item => item.machine === 'box-b').at(-1), {view: points([safety, point], {
      ...journal(restored(point.name, 'verified'), 'probe-25'), unsettled: 'Rolls this server back.', unsettled_rollback: point.name})});
    // The second server's earlier read goes first.
    kit.health();
    kit.health();
    check(cardPill() === 'Rolled back · verified' && card().textContent.includes(older.name), `box-a keeps its own: ${card()?.textContent}`);
    toHome();
    const status = name => q(`#m2-home-machines [data-machine-name="${name}"] .pill`).textContent;
    check(status('box-a') === 'Healthy' && status('box-b') === 'Needs attention', `each has its own status: ${status('box-a')} / ${status('box-b')}`);
    q('[data-machine-name="box-b"]').click();
    check(cardPill() === 'Rolling back…' && card().textContent.includes(point.name), `box-b shows its open one: ${card()?.textContent}`);
  },

  // On return from an interruption the notice shows on every screen, and goes once work is checked.
  'interruption-notice'(kit) {
    const {q, check, send, base, screen, visible, openServer, failedRun, points} = kit;
    const said = () => [...document.querySelectorAll('p')].some(node => visible(node) && node.textContent === 'Checking saved work after an interruption…');
    const interrupted = () => send({state: 'unlocked', lifecycle_state: 'reconciling', lifecycle_generation: '1', seed_backup_stage: 'inactive', endable_sessions: []});
    const returns = (name, report) => {
      check(screen() === name && !said(), `expected ${name} without the notice, got ${screen()}`);
      interrupted();
      check(screen() === name && said(), `${name} says that saved work is checked, on ${screen()}`);
      send(report);
      check(!said(), `${name} drops the notice`);
    };
    const fresh = base({poc_targets: [], poc_configuration: {}, credit: {}});
    send(fresh);
    returns('home', fresh);
    q('#v1-open-ai').click();
    returns('ai-gate', fresh);
    const report = base({tasks: [failedRun('1')]});
    send({...base(), state: 'locked'});
    send(report);
    returns('ai-chat', report);
    openServer(report, points([]));
    returns('machine-detail', report);
    q('#m2-continue').click();
    returns(screen(), report);
  },

  // The AI screens name the work session that needs the person, in the words of its setup screen.
  'work-notice'(kit) {
    const {q, check, send, base, screen, visible, task, guard, touch, message} = kit;
    message({harness_ready: 'notice'});
    const session = (machine, more) => ({identity: `s-${machine}`, session_state: 'running', bound_set: [machine], goal: {text: 'Install Hermes'}, ...more});
    const run = (machine, more) => task(machine, {machine, start_session: `s-${machine}`, status: 'paused', goal: 'Install Hermes', completed: [], verification: [], ...more});
    const pin = {pause_reason: 'trusted host pin missing; configure it before Resume'};
    const pinWords = 'The machine’s trusted host key is missing. Configure it before Resume.';
    const over = 'This task’s session has ended. Its history stays here, but it cannot continue.';
    const cases = [
      ['paused', [session('box-a')], [run('box-a', pin)], 'box-a: paused.', [pinWords]],
      ['holding its key', [session('box-a', {session_state: 'waiting',
        readiness_reason: 'Inference key required for another request; existing job collection remains available.'})], [run('box-a', {status: 'running'})],
      'box-a: waiting for you.', ['Resupply the AI connection key to continue. The page can still collect the earlier command’s result.']],
      ['other AI settings', [session('box-a', {readiness_reason: 'Automatic inference waits for the admitted endpoint and model. Restore them, or explicitly Resume with the displayed configuration. Existing job collection remains available.'})], [run('box-a', {status: 'running'})],
        'box-a: waiting for you.', ['Restore the earlier AI connection settings, or use Resume to approve the settings shown here. The page can still collect the earlier command’s result.']],
      ['asking', [session('box-a')], [run('box-a', {status: 'running', proposal: {call_id: 'c1', tool: {name: 'ask_operator', arguments: {}}},
        operator_question: {purpose: 'Approve the login on this page?', choices: ['Done', "Can't"]}})], 'box-a: waiting for you.', ['Approve the login on this page?']],
      ['expired', [], [run('box-a', {pause_reason: 'session expired', session_ended: true})], 'box-a: ended.',
        ['The session has expired. Review the session controls before continuing.', over]],
      ['ended', [], [run('box-a', {status: 'running', session_ended: true})], 'box-a: ended.', [over]],
      ['none', [], [run('box-a', {status: 'complete', verdict: fixtures.delivered, session_ended: true})]],
      ['several', [session('box-a'), session('box-b')], [run('box-a', {status: 'running'}), run('box-b', pin), run('box-c', {session_ended: true})],
        'box-b: paused.', [pinWords], '2 other servers have work sessions too.'],
    ];
    const [box] = base().poc_targets;
    const notice = q('#m15-work');
    check(notice, 'the page has no work notice');
    for (const [name, ai] of [['ai-gate', {poc_configuration: {}, credit: {}}], ['ai-chat', {}]]) {
      for (const [what, sessions, tasks, state, reasons, others = ''] of cases) {
        const label = `${name}, ${what}`;
        // The page is on the screen before the interruption, and the report after it brings the session.
        send({...base(), state: 'locked'});
        send(base({...ai, poc_targets: []}));
        if (name === 'ai-gate') q('#v1-open-ai').click();
        check(screen() === name && !visible(notice), `${label}: starts without a notice, on ${screen()}`);
        const report = base({...ai, sessions, tasks, poc_targets: ['box-a', 'box-b', 'box-c'].map(machine => ({...box, machine})),
          setup: ['box-a', 'box-b', 'box-c'].map(machine => ({entry: {machine, vendor: 'own', product: 'server', region: 'home', cost: {amount: '0', unit: 'sat', period: 'month'}}}))});
        send(report);
        check(screen() === name && visible(notice) === Boolean(state), `${label}: notice ${visible(notice)} on ${screen()}`);
        if (!state) continue;
        check(q('#m15-work-state').textContent === `Work session for ${state}`, `${label}: says ${q('#m15-work-state').textContent}`);
        check(q('#m15-work-reason').textContent === reasons.join(' '), `${label}: gives ${q('#m15-work-reason').textContent}`);
        check(q('#m15-work-others').textContent === others, `${label}: counts ${q('#m15-work-others').textContent}`);
        const open = q('#m15-work-open');
        const machine = state.split(':')[0];
        check(notice.getAttribute('aria-label') === 'Work session' && open.getAttribute('aria-label') === `Open setup for ${machine}`, `${label}: names`);
        touch(open, label);
        guard(label);
        for (const gone of ['locked', 'in-use', 'lost']) {
          send({state: gone});
          check(!visible(notice) && !notice.textContent.includes('box-'), `${label}: the ${gone} screen shows no session`);
        }
        send(base({...ai, poc_targets: []}));
        if (name === 'ai-gate') q('#v1-open-ai').click();
        send(report);
        open.click();
        check(screen() === 'installing' && q('#m2-plan-approvals').textContent === machine, `${label}: opens ${screen()}`);
        if (sessions.length) check(q('#m2-work').textContent.includes(`Setting up ${state}`), `${label}: the setup screen gives another state`);
        for (const reason of reasons) check(q('#m2-work').textContent.includes(reason), `${label}: the setup screen does not say ${reason}`);
      }
    }
    // Drafting another task leaves the ended one named.
    send({...base(), state: 'locked'});
    kit.openServer(base({poc_configuration: {}, credit: {}, tasks: [run('box-a', {status: 'running', session_ended: true})]}), kit.points([]));
    q('[data-maintenance="repair"]').click();
    check(screen().startsWith('ai-') && visible(notice) && q('#m15-work-state').textContent === 'Work session for box-a: ended.',
      `after a draft: ${screen()} says ${q('#m15-work-state').textContent}`);
  },

  // An earlier rollback to another point does not take over a later run's card.
  'journal-other-run'(kit) {
    const {check, base, openServer, failedRun, points, trigger, cardPill, journal, restored} = kit;
    const {point, older} = fixtures;
    openServer(base({tasks: [failedRun('j2')]}), points([older, point], {...journal(restored(older.name, 'verified')), answered: true}));
    check(cardPill() === 'Action recommended' && trigger()?.dataset.guidedRollback === point.name,
      `this run's own point is offered: ${cardPill()} / ${trigger()?.dataset.guidedRollback}`);
  },

  // A run that lacked a decisive check stays unconfirmed when its report becomes a summary; a run
  // whose full report passed stays healthy.
  'summary-unconfirmed'(kit) {
    const {q, check, send, base, openServer, task, service, exec, points} = kit;
    const goal = fixtures.hermesGoal;
    const summary = id => ({summary: true, id, revision: 1, start_session: kit.at(id), machine: 'box-a', status: 'complete', goal,
      pause_reason: null, verdict: fixtures.delivered, delivered_urls: []});
    const live = () => q('#m2-machine-live').textContent;
    openServer(base({tasks: [task('u', {verdict: fixtures.delivered, goal, ...service(true),
      completed: [exec('hermes --version', 0, 'hermes 1.4.0')]})]}), points([fixtures.point]));
    check(live() === 'Needs attention', `a missing config check is unconfirmed: ${live()}`);
    send(base({tasks: [summary('u')]}));
    check(live() === 'Needs attention', `its summary stays unconfirmed: ${live()}`);
    send(base({tasks: [task('g', {verdict: fixtures.delivered, goal, ...service(true),
      completed: [exec('hermes --version', 0, 'hermes 1.4.0'), exec('hermes config check', 0, 'ok')]})]}));
    check(live() === 'Healthy', `a passing run is healthy: ${live()}`);
    send(base({tasks: [summary('g')]}));
    check(live() === 'Healthy', `its summary stays healthy: ${live()}`);
  },

  // Once the report holds only the run's status and verdict, the saved record of that run decides,
  // also after a lock. A server with no record of any run is not called healthy.
  'aged-out-unconfirmed'(kit) {
    const {q, check, send, base, openServer, task, service, exec, points, toHome} = kit;
    const goal = fixtures.hermesGoal;
    const live = () => q('#m2-machine-live').textContent;
    const [box] = base().poc_targets;
    const latest_work = {status: 'complete', verdict: fixtures.delivered};
    const aged = () => base({poc_targets: [{...box, latest_work}, {...box, machine: 'box-b', host: 'box-b.lan', latest_work}]});
    const version = () => exec('hermes --version', 0, 'hermes 1.4.0');
    const config = () => exec('hermes config check', 0, 'ok');
    const run = (id, completed, more = {}) => base({tasks: [task(id, {verdict: fixtures.delivered, goal, ...service(true), completed, ...more})]});
    openServer(run('u', [version()]), points([fixtures.point]));
    check(live() === 'Needs attention', `a missing config check is unconfirmed: ${live()}`);
    send(aged());
    check(live() === 'Needs attention', `its status and verdict alone stay unconfirmed: ${live()}`);
    q('#m2-continue').click();
    check(!q('#ready-title').textContent.includes('is ready!'), `its result is not called ready: ${q('#ready-title').textContent}`);
    toHome();
    const other = q('[data-machine-name="box-b"] .pill').textContent;
    check(other === 'Needs attention', `a server without any saved evidence is not healthy: ${other}`);
    send({...base(), state: 'locked'});
    openServer(aged(), points([fixtures.point]));
    check(live() === 'Needs attention', `it stays unconfirmed after a lock: ${live()}`);
    send(run('g', [version(), config()]));
    send(aged());
    check(live() === 'Healthy', `a run that passed every check stays healthy: ${live()}`);
    send(run('u2', [version()]));
    send(aged());
    check(live() === 'Needs attention', `an earlier passing run does not vouch for a newer one: ${live()}`);
    send(run('m', [version(), config()], {goal: fixtures.manualGoal}));
    send(aged());
    check(live() === 'Healthy', `a passing manual run stays healthy: ${live()}`);
  },

  // A manual run binds no point: its incomplete rollback still warns after a lock, also when a retry
  // is refused and a later run passes its checks.
  'manual-incomplete-after-lock'(kit) {
    const {q, check, send, base, openServer, task, service, passing, points, ask, answer, restored, rollBack, cardPill, trigger} = kit;
    const {point, safety} = fixtures;
    const live = () => q('#m2-machine-live').textContent;
    const manual = id => base({tasks: [task(id, {verdict: fixtures.delivered, goal: fixtures.manualGoal, ...service(true), completed: passing().slice(0, 2)})]});
    const clean = points([point]);
    const journal = points([safety, point], kit.journal(restored(point.name, 'incomplete')));
    openServer(manual('m1'), clean);
    check(live() === 'Healthy' && !cardPill(), `the manual run starts healthy: ${live()}`);
    q(`[data-rollback="${point.name}"]`).click();
    answer(ask('preview'), {approval: ['Restore.'], step: {kind: 'restore', name: point.name}});
    q('#m11-approve-yes').click();
    kit.health();
    answer(ask('run'), {settled: 'done', outcome: restored(point.name, 'incomplete'), view: journal});
    q('#m11-approve-no').click();
    check(live() === 'Needs attention', `an incomplete manual rollback warns: ${live()}`);
    send({...base(), state: 'locked'});
    openServer(manual('m1'), journal);
    check(live() === 'Needs attention', `the warning survives a lock: ${live()}`);
    check(cardPill() === 'Rollback incomplete' && trigger()?.dataset.guidedRollback === point.name, `the card says why: ${cardPill()}`);
    answer(rollBack(point.name), {settled: 'done', outcome: {kind: 'refused', reason: {kind: 'write_failed'}}, view: journal});
    q('#m11-approve-no').click();
    check(live() === 'Needs attention', `a refused retry keeps the warning: ${live()}`);
    send({...manual('m2'), journal_position: 30});
    const later = {...journal, position: 30};
    answer(kit.ask('view'), {view: later});
    check(cardPill() === 'Rollback incomplete', 'a refused retry replaced the warning');
    q('#m11-points-state button').click();
    check(live() === 'Health not checked', 'the mark cannot reuse health');
    send({...base(), state: 'locked'});
    openServer(manual('m2'), later);
    check(live() === 'Healthy' && !cardPill() && q('#m11-points-state').textContent.includes('Rollback incomplete · attempt'),
      'marking after a refused retry survives a lock');
  },

  // The Servers list warns of an incomplete rollback right after an unlock, with no server opened: from
  // the saved record at once, and from the vault's own view when that record is gone.
  'servers-list-after-lock'(kit) {
    const {check, send, base, openServer, task, service, passing, points, asks, answer, toHome, tick, listed, relock} = kit;
    const {point, safety} = fixtures;
    const manual = id => base({tasks: [task(id, {verdict: fixtures.delivered, goal: fixtures.manualGoal, ...service(true), completed: passing().slice(0, 2)})]});
    const incomplete = points([safety, point], kit.journal(kit.restored(point.name, 'incomplete')));
    openServer(manual('m1'), incomplete);
    toHome();
    check(listed() === 'Needs attention', `the list warns before the lock: ${listed()}`);
    relock(manual('m1'));
    check(listed() === 'Needs attention', `the list warns right after the unlock: ${listed()}`);
    answer(asks('view').at(-1), {view: incomplete});
    check(listed() === 'Needs attention', `the vault's view keeps the warning: ${listed()}`);
    // Without the saved record, the list reads the vault's view by itself; a failed read is repeated.
    send({...base(), state: 'locked'});
    localStorage.removeItem('farseed-servers');
    const views = asks('view').length;
    relock(manual('m1'));
    check(listed() === 'Checking…', `the first paint claims nothing before the vault's view: ${listed()}`);
    check(asks('view').length === views + 1, 'the list asks for the vault’s view once');
    answer(asks('view').at(-1), {error: 'The app is busy.'});
    check(listed() === 'Could not read status', `a failed read claims nothing either: ${listed()}`);
    check(asks('view').length === views + 1, 'a failed read is not repeated at once');
    tick(16000);
    kit.health();
    check(asks('view').length === views + 2, 'the timer repeats it');
    answer(asks('view').at(-1), {view: incomplete});
    check(listed() === 'Needs attention', `the vault's view alone brings the warning: ${listed()}`);
    const before = asks('view').length;
    send({...manual('m2'), journal_position: 30});
    check(asks('view').length === before + 1, 'new work must refresh the view even with a warning');
    answer(kit.ask('view'), {view: {...incomplete, position: 30}});
    check(listed() === 'Needs attention', 'later work cannot clear the warning');
  },

  // A later verified rollback clears the list's warning too, also after a lock.
  'servers-list-verified-rollback'(kit) {
    const {check, base, openServer, task, service, passing, points, asks, answer, restored, rollBack, toHome, listed, relock} = kit;
    const {point, safety} = fixtures;
    const report = base({tasks: [task('v1', {verdict: fixtures.delivered, goal: fixtures.manualGoal, ...service(true), completed: passing().slice(0, 2)})]});
    const last = (name, verdict) => points([safety, point], {rollback: {name: point.name, safety: name, verdict}});
    openServer(report, last(safety.name, {kind: 'incomplete', reverted: true}));
    answer(rollBack(point.name), {settled: 'done', outcome: restored(point.name, 'verified', {safety: '20261223T030000Z-5afe0002'}),
      view: last('20261223T030000Z-5afe0002', {kind: 'verified'})});
    kit.health();
    toHome();
    check(listed() !== 'Needs attention', `a verified rollback clears the list: ${listed()}`);
    relock(report);
    check(listed() === 'Checking…', `it stays cleared after a lock: ${listed()}`);
    answer(asks('view').at(-1), {view: last('20261223T030000Z-5afe0002', {kind: 'verified'})});
    check(listed() === 'Health not checked', 'a verified result alone cannot make it healthy');
    kit.health();
    check(listed() === 'Health not checked', 'reading started before the view');
    kit.health();
    check(listed() === 'Healthy', 'fresh health after verification');
  },

  // The switcher on a server's page shows the other servers' status under the same rule, and that
  // page reads their views too.
  'switcher-waits-for-view'(kit) {
    const {q, check, base, openServer, task, service, passing, points, asks, answer, tick, health} = kit;
    const [box] = base().poc_targets;
    const run = (id, machine) => task(id, {machine, verdict: fixtures.delivered, goal: fixtures.manualGoal, ...service(true), completed: passing().slice(0, 2)});
    const status = () => q('[data-switch-server="box-b"] .pill').textContent;
    const others = () => asks('view').filter(item => item.machine === 'box-b');
    openServer(base({poc_targets: [box, {...box, machine: 'box-b', host: 'box-b.lan'}], tasks: [run('a', 'box-a'), run('b', 'box-b')]}), points([]));
    check(status() === 'Checking…', `the other server waits for its view: ${status()}`);
    const before = others().length;
    answer(others().at(-1), {error: 'The app is busy.'});
    check(status() === 'Could not read status' && others().length === before, `a failed read claims nothing: ${status()}`);
    tick(16000);
    health();
    check(others().length === before + 1, 'the page asks for the other server’s view again');
    answer(others().at(-1), {view: points([])});
    check(status() === 'Healthy', `its view makes it healthy: ${status()}`);
  },

  // A rollback on a server whose runs left the report is recorded without one. New work leaves it visible.
  'servers-list-aged-out'(kit) {
    const {check, send, base, openServer, task, service, passing, points, toHome, screen, asks, answer, listed, relock} = kit;
    const {point, safety} = fixtures;
    const run = id => task(id, {verdict: fixtures.delivered, goal: fixtures.manualGoal, ...service(true), completed: passing().slice(0, 2)});
    const [box] = base().poc_targets;
    const aged = base({poc_targets: [{...box, latest_work: {status: 'complete', verdict: fixtures.delivered, start_session: kit.at('a1')}}]});
    openServer(base({tasks: [run('a1')]}), points([safety, point]));
    toHome();
    relock(aged);
    const incomplete = points([safety, point], kit.journal(kit.restored(point.name, 'incomplete')));
    answer(asks('view').at(-1), {view: incomplete});
    check(listed() === 'Needs attention', `the list warns with only a status and verdict: ${listed()}`);
    relock(aged);
    check(listed() === 'Needs attention', `it warns right after another unlock: ${listed()}`);
    // The earlier run coming back in full is not a later one.
    send(base({tasks: [run('a1')]}));
    check(listed() === 'Needs attention', `an earlier run does not answer it: ${listed()}`);
    relock(aged);
    const live = {identity: kit.at('a2'), session_state: 'active', bound_set: ['box-a'], goal: {text: fixtures.manualGoal}};
    // Work that opened and ended with no run does not answer it either.
    send({...aged, sessions: [live]});
    send(aged);
    if (screen() !== 'home') toHome();
    check(listed() === 'Needs attention', `work without a run does not answer it: ${listed()}`);
    send(base({sessions: [live], tasks: [{...run('a2'), status: 'running', verdict: null}]}));
    send(base({sessions: [live], tasks: [run('a2')]}));
    send(base({tasks: [run('a2')]}));
    if (screen() !== 'home') toHome();
    answer(asks('view').at(-1), {view: {...incomplete, position: 30}});
    check(listed() === 'Needs attention', 'the warning survives completed work');
  },

  // A rollback whose reply is lost when the worker is replaced shows with the next fresh view.
  'pending-worker-change'(kit) {
    const {check, send, base, openServer, failedRun, points, rollBack, cardPill, health, asks, answer, setGeneration} = kit;
    const {point, safety} = fixtures;
    openServer(base({tasks: [failedRun('w')]}), points([point]));
    rollBack(point.name);
    check(kit.q('#m11-approve-state').textContent.startsWith('Rolling back on the server'), 'the window follows the step');
    const views = asks('view').length;
    setGeneration('2');
    send(base({tasks: [failedRun('w')]}));
    health();
    check(asks('view').length > views, 'the replaced worker is asked for a fresh view');
    answer(asks('view').at(-1), {view: points([safety, point], {rollback: {name: point.name, safety: safety.name, verdict: {kind: 'verified'}}})});
    check(cardPill() === 'Rolled back · verified', `the journal's result settles the card: ${cardPill()}`);
  },

  // A worker error without a view is told in the window. The page asks for a fresh view by itself.
  'pending-stale-listing'(kit) {
    const {q, check, base, openServer, failedRun, points, rollBack, cardPill, trigger, answer, health, asks, tick} = kit;
    const {point} = fixtures;
    openServer(base({tasks: [failedRun('l')]}), points([point]));
    const run = rollBack(point.name);
    const [views, lists] = [asks('view').length, asks('list').length];
    answer(run, {error: 'The app could not save the result.'});
    check(q('#m11-approve-state').textContent === 'The app could not save the result. If the rollback started, its cards follow it.', 'the window says what is known');
    q('#m11-approve-no').click();
    tick(1000);
    health();
    check(asks('view').length === views + 1, 'the page asks for a fresh view by itself');
    tick(1000);
    check(asks('view').length === views + 1, 'one view is asked for at a time');
    answer(asks('view').at(-1), {error: 'The app is busy.'});
    tick(16000);
    health();
    check(asks('view').length === views + 2, 'the view is asked for again');
    answer(asks('view').at(-1), {view: points([point])});
    check(cardPill() === 'Action recommended' && trigger()?.dataset.guidedRollback === point.name && !trigger().disabled,
      `the rollback is offered again: ${cardPill()}`);
    check(asks('list').length === lists, 'no listing was asked for by a tap');
  },

  // The fresh view after a worker error can show the step still open: it is then read back.
  'pending-error-open-step'(kit) {
    const {check, base, openServer, failedRun, points, rollBack, cardPill, answer, health, asks, tick, restored} = kit;
    const {point, safety} = fixtures;
    openServer(base({tasks: [failedRun('e')]}), points([point]));
    const run = rollBack(point.name);
    const views = asks('view').length;
    answer(run, {error: 'The app could not save the result.'});
    tick(1000);
    health();
    check(asks('view').length === views + 1, 'the page asks for a fresh view by itself');
    answer(asks('view').at(-1), {view: points([point], {unsettled: `Restore ${point.name}.`})});
    check(cardPill() === 'Rolling back…', `an open step stays pending: ${cardPill()}`);
    tick(31000);
    health();
    check(asks('recover').length === 1, 'the open step is read back');
    answer(asks('recover')[0], {settled: 'done', outcome: restored(point.name, 'verified'),
      view: points([safety, point], {rollback: {name: point.name, safety: safety.name, verdict: {kind: 'verified'}}})});
    check(cardPill() === 'Rolled back · verified', `its result settles the card: ${cardPill()}`);
  },

  // After a lock the journal's verified or partial result still answers the failed run.
  'outcome-after-lock'(kit) {
    const {q, check, send, base, openServer, failedRun, points, cardPill, trigger} = kit;
    const {point, safety} = fixtures;
    const journal = kind => points([safety, point], {rollback: {name: point.name, safety: safety.name, verdict: {kind}}});
    send({...base(), state: 'locked'});
    openServer(base({tasks: [failedRun('k')]}), journal('verified'));
    check(cardPill() === 'Rolled back · verified' && !trigger(), `a journaled verified rollback stands: ${cardPill()}`);
    check(q('#m2-machine-live').textContent !== 'Needs attention', 'the verified rollback answers the failed run');
    send({...base(), state: 'locked'});
    openServer(base({tasks: [failedRun('k')]}), journal('partial'));
    check(cardPill() === 'Rollback partial' && !trigger(), `a journaled partial rollback stands: ${cardPill()}`);
  },

  // Verified says the required checks passed, and names an advisory check that failed without saying
  // that it failed before.
  'verified-still-failing'(kit) {
    const {q, check, base, openServer, failedRun, points, rollBack, answer, restored, cardPill, card} = kit;
    const {point, safety} = fixtures;
    openServer(base({tasks: [failedRun('f')]}), points([point]));
    const outcome = restored(point.name, 'verified', {checks: [
      {tool: 'hermes', command: 'hermes config check', passed: true, required: true},
      {tool: 'claude-code', command: 'claude doctor', passed: false, required: false}]});
    answer(rollBack(point.name), {settled: 'done', outcome, view: points([safety, point], kit.journal(outcome))});
    const text = card()?.textContent ?? '';
    check(cardPill() === 'Rolled back · verified' && text.includes('the required checks passed') && text.includes('Advisory checks that failed: claude doctor'),
      `verified names what failed: ${text.slice(0, 300)}`);
    check(!/every check|passes again|already failed|as when the point was saved/.test(text), `no claim about when it failed: ${text}`);
    const line = q('#m11-points-state').textContent;
    check(line.includes('claude doctor') && !line.includes('already failed'), `the restore point list makes no such claim either: ${line}`);
  },

  // A rollback that could not reinstall an npm version is never called verified: the restore point
  // list warns, names that tool and version, and still offers the undo to the safety point.
  'partial-rollback'(kit) {
    const {q, visible, check, base, openServer, failedRun, points, rollBack, answer, restored, guard} = kit;
    const {point, safety} = fixtures;
    openServer(base({tasks: [failedRun('p')]}), points([point]));
    const outcome = restored(point.name, 'partial', {npm: [
      {package: 'openclaw', version: '2026.12.1', installed: true}, {package: '@openai/codex', version: '0.46.0', installed: false}]});
    answer(rollBack(point.name), {settled: 'done', outcome, view: points([safety, point], kit.journal(outcome))});
    const state = q('#m11-points-state');
    const pill = state.querySelector('.pill');
    check(pill?.textContent === 'Rollback partial', `a partial rollback is labelled partial: ${pill?.textContent}`);
    check(pill.dataset.tone === 'warn', `a partial rollback warns: ${pill.dataset.tone}`);
    check(state.textContent.includes('@openai/codex@0.46.0') && !state.textContent.includes('openclaw'),
      `only the version that is missing is named: ${state.textContent}`);
    check(visible(q('#m11-points-undo')) && !q('#m11-points-undo').disabled, 'the undo to the safety point stays available');
    guard('partial restore point result');
  },

  // After a reload only the vault's journal is left: both cards still say partial and name every
  // version that is missing. A result that names none says so, and is never called verified.
  'partial-after-reload'(kit) {
    const {q, visible, check, send, base, openServer, failedRun, points, card, cardPill, guard} = kit;
    const {point, safety} = fixtures;
    const journal = (npm, more = {}) => points([safety, point], {rollback: {name: point.name, safety: safety.name,
      verdict: {kind: 'partial'}, ...(npm && {checks: [], npm})}, ...more});
    const list = () => q('#m11-points-state');
    const both = (words, what) => {
      const pill = list().querySelector('.pill');
      check(cardPill() === 'Rollback partial', `${what}: the rollback card says ${cardPill()}`);
      check(pill?.textContent === 'Rollback partial' && pill.dataset.tone === 'warn', `${what}: the restore point card says ${list().textContent}`);
      for (const word of words) for (const text of [card().textContent, list().textContent]) check(text.includes(word), `${what}: ${word} is named: ${text}`);
      check(!/verified/i.test(list().textContent), `${what}: nothing is called verified: ${list().textContent}`);
    };
    openServer(base({tasks: [failedRun('r')]}), journal([{package: '@openai/codex', version: '0.46.0', installed: false},
      {package: 'openclaw', version: '2026.12.1', installed: false}]));
    both(['@openai/codex@0.46.0', 'openclaw@2026.12.1'], 'reload');
    check(visible(q('#m11-points-undo')), 'the undo stays offered');
    guard('partial result after a reload');
    send({...base(), state: 'locked'});
    openServer(base({tasks: [failedRun('r')]}), journal());
    both(['a recorded tool version'], 'no versions recorded');
    // A save alone does not answer a rollback.
    send({...base(), state: 'locked'});
    openServer(base({tasks: [failedRun('r')]}), journal([], {saved_since: true}));
    check(list().querySelector('.pill')?.textContent === 'Rollback partial' && cardPill() === 'Rollback partial', `a later save is not answered by the rollback: ${list().textContent}`);
  },

  // One page: a verified rollback, then a partial one whose reply is lost. Whatever brings the
  // journal's result, neither card keeps the first one's green label.
  'lost-reply-after-verified'(kit) {
    const {q, check, base, openServer, failedRun, points, rollBack, restored, answer, asks, ask, tick, health, card, cardPill} = kit;
    const {point, safety} = fixtures;
    const second = '20261223T030000Z-5afe0002';
    const verified = () => points([safety, point], {rollback: {name: point.name, safety: safety.name, verdict: {kind: 'verified'}, checks: [], npm: []}});
    const journal = (safetyName, verdict, version) => points([{...safety, name: safetyName}, safety, point], {rollback: {name: point.name, safety: safetyName, verdict,
      checks: [], npm: version ? [{package: '@openai/codex', version, installed: false}] : []}});
    const list = () => q('#m11-points-state');
    const pill = () => list().querySelector('.pill')?.textContent;
    openServer(base({tasks: [failedRun('v')]}), points([point]));
    answer(rollBack(point.name), {settled: 'done', outcome: restored(point.name, 'verified'), view: verified()});
    check(cardPill() === 'Rolled back · verified' && pill() === 'Rolled back · verified', `the first rollback is verified: ${cardPill()} / ${pill()}`);
    q(`[data-rollback="${point.name}"]`).click();
    answer(ask('preview'), {approval: ['Restore.'], step: {kind: 'restore', name: point.name}});
    q('#m11-approve-yes').click();
    health();
    // No answer ever comes: the page gives up on it and reads the vault's own view.
    const views = asks('view').length;
    tick(401000);
    health();
    check(q('#m11-approve').open && q('#m11-approve-state').textContent.startsWith('No answer came back.'), 'the window says that the answer is missing');
    q('#m11-approve-no').click();
    check(asks('view').length > views, 'the page asks the vault how it ended');
    answer(asks('view').at(-1), {view: journal(second, {kind: 'partial'}, '0.46.0')});
    check(cardPill() === 'Rollback partial' && card().textContent.includes('@openai/codex@0.46.0'), `the rollback card reads the journal: ${card()?.textContent}`);
    check(pill() === 'Rollback partial' && list().textContent.includes('@openai/codex@0.46.0'), `so does the restore point card: ${list().textContent}`);
    // A rollback this page did not wait for, such as one held while offline, shows with the next view.
    q('#m11-points-refresh').click();
    health();
    answer(ask('list'), {settled: 'done', outcome: {kind: 'listed'}, view: journal('20261223T040000Z-5afe0003', {kind: 'partial'}, '0.47.0')});
    for (const text of [card().textContent, list().textContent]) check(text.includes('@openai/codex@0.47.0') && !text.includes('0.46.0'), `the newest result replaces the last: ${text}`);
    // The journal can also say that a rollback ran and its result is unknown.
    q('#m11-points-refresh').click();
    health();
    answer(ask('list'), {settled: 'done', outcome: {kind: 'listed'}, view: journal('20261223T050000Z-5afe0004', null)});
    check(cardPill() === 'Rollback result unknown' && pill() === 'Rollback result unknown', `an unknown result replaces it too: ${cardPill()} / ${pill()}`);
  },

  // A rollback that ended elsewhere, such as one held while offline, replaces what an earlier save said.
  'newer-rollback-over-save'(kit) {
    const {q, check, base, openServer, task, service, passing, points, ask, answer, health, journal, restored} = kit;
    const {point, safety} = fixtures;
    const pill = () => q('#m11-points-state .pill')?.textContent;
    openServer(base({tasks: [task('1', {verdict: fixtures.delivered, goal: fixtures.manualGoal, ...service(true), completed: passing()})]}), points([]));
    q('#m11-points-save').click();
    answer(ask('preview'), {approval: ['Saves.'], step: {kind: 'snapshot', name: point.name}});
    q('#m11-approve-yes').click();
    health();
    answer(ask('run'), {settled: 'done', outcome: {kind: 'saved', verified: true, name: point.name, bytes: 4096, files: 3}, view: points([point])});
    check(pill() === 'Saved · verified', `the save shows its own result: ${pill()}`);
    q('#m11-points-refresh').click();
    health();
    answer(ask('list'), {settled: 'done', outcome: {kind: 'listed'}, view: points([safety, point], journal(restored(point.name, 'partial')))});
    check(pill() === 'Rollback partial' && !q('#m11-points-state').textContent.includes('Restore point saved'), `the newer rollback replaces it: ${pill()}`);
  },

  // Start and End, then a rollback that answers running, then partial.
  'start-end-flow'(kit) {
    const {q, qa, check, send, base, openServer, saveGuided, startButton, startRequest, posted, guard, touch, card, cardPill, trigger, task,
      rollBack, answer, points, tick, health, ask, restored} = kit;
    const {point} = fixtures;
    openServer(base(), points([]));
    guard('new server');
    q('#m2-continue').click();
    guard('guided restore point step');
    for (const pick of qa('#guided-gate [data-guided-tool]')) touch(pick, `pick ${pick.dataset.guidedTool}`);
    q('#guided-gate [data-guided-tool="codex"]').click();
    saveGuided({name: point.name});
    check(q('#m2-progress [data-guided-step="restore-point"] .pill')?.textContent === 'Saved · verified', 'the progress shows the saved point');
    const start = startButton();
    check(start && !start.disabled, 'Start appears once the point is saved');
    guard('saved point, Start shown');
    start.click();
    const started = startRequest();
    const at = ['Step 1 (Pre-change restore point):', 'Step 2 (Fixed steps):', 'Step 3 (Verify checks and services):']
      .map(text => started?.goal?.indexOf(text) ?? -1);
    check(started?.machine === 'box-a' && started.template === 'standard-bundle@1' && JSON.stringify(started.options) === '{"hermes":true,"codex":true,"t3code":true}' && at[0] > 0 && at[1] > at[0] && at[2] > at[1] &&
      started.goal.includes(`Verified restore point ${point.name}`) && started.goal.includes('Hermes, Codex, T3 Code'),
      `Start posts the guided goal: ${String(started?.goal).slice(0, 300)}`);
    const live = {identity: 's-flow', session_state: 'active', bound_set: ['box-a'], goal: {text: started.goal}};
    const paused = task('flow', {start_session: 's-flow', status: 'paused', goal: started.goal, pause_reason: 'Waiting', completed: [], verification: []});
    send(base({sessions: [live], tasks: [paused]}));
    check(card() && trigger()?.disabled, 'a paused run offers its rollback once the work ends');
    const end = card().querySelector('[data-rollback-end-session]');
    touch(end, 'End to roll back');
    guard('paused run');
    end.click();
    const ended = posted().map(item => item?.task).filter(Boolean).at(-1);
    check(ended?.action === 'end-session' && ended.session === 's-flow', `End posts its request: ${JSON.stringify(ended)}`);
    send(base({sessions: [{...live, session_state: 'ended'}], tasks: [paused]}));
    health();
    answer(rollBack(point.name), {settled: 'running', view: points([point], {unsettled: `Restore ${point.name}.`})});
    check(cardPill() === 'Rolling back…', `running stays pending: ${cardPill()}`);
    tick(31000);
    health();
    const outcome = restored(point.name, 'partial', {npm: [{package: '@openai/codex', version: '0.46.0', installed: false}]});
    answer(ask('recover'), {settled: 'done', outcome, view: points([fixtures.safety, point], kit.journal(outcome))});
    check(cardPill() === 'Rollback partial' && card().textContent.includes('@openai/codex@0.46.0'), `partial is stated: ${cardPill()}`);
    guard('partial rollback');
  },
};

// Controls run in both themes; the rest in dark only.
// Supply the same ROLLBACK_VIEWS file to the native replay test and this offline run.
if (!fixtures.vaultViews) delete pageControls['state-vault-replay'];
const bothThemes = new Set(['standard-install-guided', 'start-end-flow', 'work-notice']);

async function runPageControls({names = Object.keys(pageControls), sources, each = false} = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'guided-bundle-'));
  let browser;
  const failures = [];
  try {
    browser = await launchBrowser(directory);
    const page = sources ?? await pageSources();
    const url = await writePage(directory, page);
    const table = `{${Object.entries(pageControls).map(([name, run]) => `${JSON.stringify(name)}: ${run.toString().replace(/^(async )?'[^']+'/, '$1function')}`).join(',\n')}}`;
    for (const name of names) {
      for (const theme of bothThemes.has(name) ? ['dark', 'light'] : ['dark']) {
        const [width, height] = theme === 'dark' ? [390, 844] : [360, 644];
        const script = `window.pageIssues = [];
window.postedToWorker = [];
window.clockSkew = 0;
window.intervals = [];
{ const now = Date.now.bind(Date); Date.now = () => now() + window.clockSkew;
  const every = window.setInterval.bind(window); window.setInterval = (run, ms, ...rest) => { intervals.push(run); return every(run, ms, ...rest); }; }
Object.defineProperty(document, 'visibilityState', {configurable: true, get: () => 'visible'});
try { ${theme === 'light' ? "localStorage.setItem('farseed-theme', 'light')" : "localStorage.removeItem('farseed-theme')"}; localStorage.removeItem('farseed-servers'); } catch {}
window.workers = [];
globalThis.Worker = class { constructor() { workers.push(this); this.heard = []; } postMessage(message) {
  postedToWorker.push(message);
  if (message.request?.page_aggregate) this.onmessage({data: {page_aggregate: {request: message.request.page_aggregate.request, clean: true}}});
} terminate() {} addEventListener(type, heard) { this.heard.push(heard); } };
Object.defineProperty(navigator, 'storage', {configurable: true, value: {persisted: async () => true, persist: async () => true}});
globalThis.fetch = async () => ({ok: false});
addEventListener('DOMContentLoaded', () => {
${page.ui}
${page.boot}
${assertMobileLayout.toString()}
${screenProblems.toString()}
const fixtures = ${JSON.stringify(fixtures)};
const pageKit = ${pageKit.toString()};
const controls = ${table};
globalThis.runControl = async name => {
  await controls[name](pageKit(fixtures));
  return {theme: document.documentElement.dataset.theme ?? 'dark'};
};
});`;
        const tab = await browser.open({url, script, width, height});
        try {
          const result = await tab.afterLoad(`runControl(${JSON.stringify(name)})`);
          if (result?.error) throw Error(result.error.split('\n')[0]);
          if (tab.issues.length) throw Error(tab.issues.join('; '));
          assert.equal(result.theme, theme);
          console.log(`PASS ${name} (${theme} ${width}x${height})`);
        } catch (error) {
          if (!each) throw Error(`${name} (${theme}): ${error.message}`);
          failures.push(name);
          console.log(`FAIL ${name} (${theme} ${width}x${height}): ${error.message}`);
        } finally {
          await tab.close();
        }
      }
    }
  } finally {
    if (browser) await browser.close();
    await rm(directory, {recursive: true, force: true, maxRetries: 5});
  }
  return failures;
}

// ---------------------------------------------------------------------------------------------
// Mutations: each removes one guard and must make its control fail.
// ---------------------------------------------------------------------------------------------
const recipeMutations = {
  'default-pick': ["['hermes', 't3code'];", "['openclaw'];"],
  'advisory-exception': ['for (const check of item.checks.filter(check => !item.advisory?.includes(check)))', 'for (const check of item.checks)'],
  'version-check': ['for (const check of item.checks.filter(', 'for (const check of item.checks.slice(1).filter('],
  'step-order': ['${step1}\\n${step2}\\n${step3}', '${step2}\\n${step1}\\n${step3}'],
  'bound-point': ['const point = name ? verified.find(item => item.name === name) : undefined;', 'const point = verified[0];'],
  'unavailable-evidence': [": !commands || reads === 'unavailable' ? 'unavailable'", ": !commands || reads === 'unavailable' ? 'failed'"],
  'credential-scope': ['including any sign-in tokens, API keys and .env files kept there', 'as they are'],
  'npm-leaves': ['an npm tool that was not installed when the point was saved stays installed', 'nothing'],
  'open-outranks': ['const open = view?.unsettled_rollback;', 'const open = undefined;'],
  'open-other-step': ['const open = view?.unsettled_rollback;', 'const open = view?.unsettled_rollback ?? view?.unsettled;'],
  'answered': ["recorded?.state === 'verified' && view.answered", 'false'],
  'earlier-warning': ['pointsView?.answered ? rollback : undefined', 'false ? rollback : undefined'],
  'missing-with-failed': ["      missing.length && `npm could not reinstall ${missing.join(', ')}.`, others", '      others'],
  'unknown-kept': ["!['verified', 'partial', 'incomplete'].includes(kind) ? 'unknown' : ", ''],
  'full-stamp': ['/^(\\d{4}-\\d\\d-\\d\\d)T(\\d\\d:\\d\\d:\\d\\d)Z$/', '/^(\\d{4}-\\d\\d-\\d\\d)T(\\d\\d:\\d\\d)/'],
};
const pageMutations = {
  'summary-state': ['state-server-summary', "if (rollback) return rollback.state", "if (false) return rollback.state"],
  'card-state': ['state-one-tap-card', 'rollback: rollbackNow(machine),', ''],
  'list-state': ['state-restore-point-card', 'if (!rollback) return own ?? [];', 'return [];'],
  'notice-anywhere': ['interruption-notice', "id('m7-checking').hidden = !waiting();", "id('m7-checking').hidden = !waiting() || view !== 'installing';"],
  'notice-needs': ['work-notice', "works.find(work => work.needs && work.state !== 'ended') ?? works.find(work => work.needs) ?? works[0]", 'works[0]'],
  'journal-order': ['state-one-tap-card', 'const late = view && view.position < before?.position;', 'const late = false;'],
  'legacy-warning': ['state-restore-point-card', 'entry?.rollback ?? entry?.incomplete', 'entry?.rollback'],
  'keep-refusal': ['state-refused', 'return tell(text);', 'return;'],
  'refusal-waits': ['state-refused-later', " || document.querySelector('dialog[open]')", ''],
  'refusal-server': ['state-refused-later', 'approval = untold.get(machine);', "approval = untold.get('box-b');"],
  'long-list': ['long-list', '?? Boolean(view.more)', '?? false'],
  'long-list-damaged': ['long-list', '?.verified ?? Boolean(view.more)', '?.verified || Boolean(view.more)'],
  'keep-unread': ['state-refused-later', "approval && approval.state !== 'failed'", 'approval'],
  'start-gate': ['standard-install-guided', " || (awaitingPoint && Boolean(node.querySelector('[data-m2-start]')))", ''],
  'rental-guided': ['standard-install-guided', 'guidedDraft(machine, \'bundle\', selectTools(), custom.value.trim())',
    "{action: 'bundle', machine, tools: selectTools(), extra: custom.value.trim()}"],
  'approved-name': ['point-binding', '(!running.step?.name || data.outcome.name !== running.step.name)', 'false'],
  'tick-screens': ['rollback-recovery', "!['machine-detail', 'installing', 'ready'].includes(view)", "view !== 'machine-detail'"],
  'manual-scope': ['manual-scope', "openApproval({kind: 'snapshot', then: action})",
    "openApproval({kind: 'snapshot', restoreIds: [...provenIds(machine), ...selectTools().map(tool => tool.id)], then: action})"],
  'consent-gate': ['snapshot-consent', 'save.disabled = busy || !draft.consent;', 'save.disabled = busy;'],
  'summary-record': ['summary-unconfirmed', "return run.kind === 'passed' || (!run.guided && run.kind === 'unavailable');", 'return true;'],
  'aged-record': ['aged-out-unconfirmed', 'finished === task ? task : undefined))', 'finished === task ? task : undefined) && finished === task)'],
  'no-record': ['aged-out-unconfirmed', 'if (!run) return provenIds(name).length > 0;', 'if (!run) return true;'],
  'saved-warning': ['servers-list-after-lock', 'const warning = savedWarning(entry);', 'const warning = undefined;'],
  'list-view': ['servers-list-after-lock', "['home', 'ai-chat', 'machine-detail'].includes(screen) && !waiting() ? targets()", 'false ? targets()'],
  'list-retry': ['servers-list-after-lock', 'statusNames(view).filter(name => viewMissing.has(name))', '[]'],
  'first-paint': ['servers-list-after-lock', "if (status[1] !== 'ok' || freshPoints(name))", 'if (true)'],
  'switcher-retry': ['switcher-waits-for-view', 'statusNames(view).filter', "(view === 'home' ? statusNames(view) : []).filter"],
  'new-work': ['servers-list-after-lock', '(!points.has(name) || stale(name))', '!points.has(name)'],
  'scheduled-view': ['pending-stale-listing', 'if (late.length &&', 'if (false &&'],
  'stale-mark': ['state-marked', 'rollbackNow(name)?.mark !== at', 'false'],
  'mark-in-flight': ['state-mark-list', 'if (state && pointsBusy(name)) state.mark = undefined;', ''],
  'collect-reason': ['state-collect-reason', "if (said) pointResults.set(name, ['', 'warn', said]);", ''],
  'reloaded-health': ['state-health-kept', '(before ?? known(name)).rollback_at', 'before?.rollback_at'],
  'health-retry': ['state-health-kept', '(attempted.get(name) ?? 0)) >= refreshEvery)', '(attempted.get(name) ?? 0)) >= 0)'],
  'relist-guided': ['state-relist-undo', 'Boolean(saved?.unsettled || saved?.relist) || !readable(machine);\n    const shown = JSON.stringify([machine, draft', 'Boolean(saved?.unsettled) || !readable(machine);\n    const shown = JSON.stringify([machine, draft'],
  'other-step-reason': ['state-collect-reason', 'view.unsettled_rollback !== before.unsettled_rollback && pointResults', '!view.unsettled_rollback && pointResults'],
  'relist-approval': ['state-relist-undo', ' || points.get(machine)?.relist) return false;', ') return false;'],
  'saved-point-gone': ['late-save-gone', '(data.view ? undefined : {name: data.outcome.name', '(false ? undefined : {name: data.outcome.name'],
  'late-save': ['late-save', "asked.kind !== 'view' && !(late && asked.kind === 'recover')", "asked.kind !== 'view' && !late"],
  'relist-stop': ['state-relist-undo', 'const stop = held || Boolean(saved?.relist);', 'const stop = held;'],
  'late-health': ['state-mark-health', '!asked.obsolete && ', ''],
  'restore-offline': ['state-offline', "if (approval.kind === 'restore' && !navigator.onLine) return;", ''],
  'lost-answer': ['state-refused', "approval.kind === 'restore' ? noRollbackAnswer", "approval.kind === 'restore' ? ''"],
  'late-recovery': ['state-late-recovery', " && !(late && asked.kind === 'recover')", ''],
  'lost-point': ['saved-point-lost', 'draft = {...draft, restorePoint: undefined};', ''],
  'make-room': ['state-refused', "if (offer) pointResults.set(name, ['', '', '', true]);", ''],
  'partial-label': ['partial-rollback', "partial: ['Rollback partial', 'warn'],", "partial: ['Rolled back · verified', 'ok'],"],
  'kept-result': ['newer-rollback-over-save', 'pointResults.delete(name);\n        resetHealth(name);', 'resetHealth(name);'],
};

async function runMutations() {
  const directory = await mkdtemp(join(tmpdir(), 'guided-mutations-'));
  try {
    const source = await readFile(recipesUrl, 'utf8');
    for (const [name, [from, to]] of Object.entries(recipeMutations)) {
      const broken = source.replace(from, to);
      assert.notEqual(broken, source, `mutation ${name} must change the source`);
      const file = join(directory, `${name}.mjs`);
      await writeFile(file, broken);
      const mod = await import(pathToFileURL(file).href);
      assert.throws(() => recipeControls(mod), `mutation ${name} must fail the recipe controls`);
      console.log(`PASS mutation ${name} (rejected)`);
    }
    const sources = await pageSources();
    for (const [name, [control, from, to]] of Object.entries(pageMutations)) {
      const ui = sources.ui.replace(from, to);
      assert.notEqual(ui, sources.ui, `mutation ${name} must change the page`);
      await assert.rejects(runPageControls({names: [control], sources: {...sources, ui}}), `mutation ${name} must fail ${control}`);
      console.log(`PASS mutation ${name} (rejected by ${control})`);
    }
  } finally {
    await rm(directory, {recursive: true, force: true, maxRetries: 5});
  }
}

if (process.argv.includes('--each')) {
  const failures = await runPageControls({each: true});
  console.log(failures.length ? `check-guided-bundle-rollback: ${failures.length} page control(s) failed: ${[...new Set(failures)].join(', ')}`
    : 'check-guided-bundle-rollback: every page control passed');
  process.exitCode = failures.length ? 1 : 0;
} else {
  recipeControls(live);
  console.log('PASS recipe controls');
  await runPageControls();
  await runMutations();
  console.log('check-guided-bundle-rollback: all controls and mutations passed');
}
