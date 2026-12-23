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
const fixtures = {
  point, newer, older, safety, delivered,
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
    rollbackAssessment, taskVerification} = mod;
  const checksPassed = task => Boolean(task?.verdict?.startsWith('Delivered (')) && Array.isArray(task.read_plan) &&
    task.read_plan.length > 0 && task.read_plan.length === task.verification?.length &&
    task.verification.every(item => item.observation?.value === true);

  assert.deepEqual(defaultGuidedBundleIds, ['hermes'], 'the default mobile assistant is the only default pick');
  assert.deepEqual(defaultGuidedBundleIds, recipes.filter(item => item.role === 'default mobile assistant').map(item => item.id));
  const options = guidedBundleOptions();
  assert.deepEqual(options.map(item => item.id), recipes.map(item => item.id));
  for (const recipe of recipes) {
    const option = options.find(item => item.id === recipe.id);
    assert.equal(option.selected, recipe.id === 'hermes');
    assert.deepEqual(option.checks, recipe.checks);
    assert.deepEqual(option.preserve, recipe.preserve);
  }
  assert.deepEqual(guidedBundleSelection(['codex', 'hermes', 'claude-code']).map(item => item.id), ['hermes', 'claude-code', 'codex']);
  assert.deepEqual(guidedBundleSelection([]).map(item => item.id), ['hermes']);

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
  const recommend = rollbackAssessment({task: failed, pointsView: view, health: {kind: 'ok'}, checksPassed});
  assert.equal(recommend.state, 'recommend');
  assert.equal(recommend.action?.name, point.name, 'the run’s bound point, not the newest one');
  assert.equal(recommend.stamp, '2026-12-22 23:00:05 UTC');
  assert.match(recommend.reason, /^The Standard AI Bundle setup finished, but these checks failed: hermes config check\./);
  const missing = rollbackAssessment({task: failed, pointsView: {known: true, points: [newer]}, health: {kind: 'ok'}, checksPassed});
  assert.equal(missing.action, undefined, 'no shortcut without the bound point');
  assert.match(missing.unavailable, /not on this server/);
  const pending = rollbackAssessment({task: failed, pointsView: view, outcome: {state: 'pending', point: point.name}, checksPassed});
  assert.deepEqual([pending.statusLabel, pending.action], ['Rolling back…', undefined]);
  assert.match(pending.reason, /reads the result by itself/);
  const verified = rollbackAssessment({task: failed, pointsView: view, outcome: {state: 'verified', point: point.name}, checksPassed});
  assert.deepEqual([verified.statusLabel, verified.action], ['Rolled back · verified', undefined], 'a verified rollback answers the failed run');
  const refused = rollbackAssessment({task: failed, pointsView: view, outcome: {state: 'refused', point: point.name, text: 'No.'}, checksPassed});
  assert.deepEqual([refused.statusLabel, refused.action?.name, refused.detail], ['Rollback refused', point.name, 'No.']);
  const interrupted = rollbackAssessment({task: guided(passing), pointsView: {...view, interrupted: {point: point.name}}, checksPassed});
  assert.equal(interrupted.action?.label, 'Finish interrupted rollback');
  assert.equal(rollbackAssessment({task: {...summaryTask, verdict: 'Handed over with findings'}, pointsView: view, checksPassed}).show, false,
    'a manual run is never offered another run’s point');
  const upgrade = {...failed, goal: fixtures.manageGoal};
  assert.match(rollbackAssessment({task: upgrade, pointsView: view, checksPassed}).reason, /^The tool upgrade finished/);
  // The journal's last rollback counts only for the run whose point it put back.
  const journal = (name, kind) => ({...view, points: [older, ...view.points],
    rollback: {name, safety: safety.name, verdict: kind === 'incomplete' ? {kind, reverted: true} : {kind}}});
  const otherRun = rollbackAssessment({task: failed, pointsView: journal(older.name, 'incomplete'), checksPassed});
  assert.deepEqual([otherRun.state, otherRun.action?.name], ['recommend', point.name], 'an older run’s rollback does not take over');
  const journaledOk = rollbackAssessment({task: failed, pointsView: journal(point.name, 'verified'), checksPassed});
  assert.deepEqual([journaledOk.statusLabel, journaledOk.action], ['Rolled back · verified', undefined], 'the journal keeps a verified result');
  assert.equal(rollbackAssessment({task: failed, pointsView: journal(point.name, 'partial'), checksPassed}).statusLabel, 'Rollback partial');
  // Work bound to no point keeps the warning of an incomplete rollback, and nothing else of the journal.
  const manualRun = {...summaryTask, id: 'm'};
  const manualOpen = rollbackAssessment({task: manualRun, pointsView: journal(older.name, 'incomplete'), checksPassed});
  assert.deepEqual([manualOpen.statusLabel, manualOpen.action?.name, manualOpen.boundToRun], ['Rollback incomplete', older.name, false]);
  for (const kind of ['verified', 'partial']) {
    assert.equal(rollbackAssessment({task: manualRun, pointsView: journal(older.name, kind), checksPassed}).show, false, `a manual run takes no journaled ${kind}`);
  }
  // A guided run that passed still offers only its own point after a later incomplete rollback to another one.
  const later = rollbackAssessment({task: guided(passing), pointsView: journal(older.name, 'incomplete'), health: {kind: 'ok'}, checksPassed});
  assert.deepEqual([later.state, later.action?.name], ['recommend', point.name]);
  assert.match(later.reason, /finished incomplete/);
  const before = journal(older.name, 'incomplete');
  before.rollback.safety = '20261221T130000Z-5afe5afe';
  assert.equal(rollbackAssessment({task: guided(passing), pointsView: before, health: {kind: 'ok'}, checksPassed}).show, false,
    'a rollback before this run’s point was saved does not answer it');
  // Verified means the required checks passed; other reported failures are named and not explained.
  const still = rollbackAssessment({task: failed, pointsView: view, checksPassed,
    outcome: {state: 'verified', point: point.name, optionalFailed: ['claude doctor']}});
  assert.match(still.reason, /the required checks passed/);
  assert.doesNotMatch(still.reason, /every check|passes again|tools’ checks pass/);
  assert.equal(still.detail, 'Checks that failed but were not required: claude doctor.');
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
  const task = (id, fields) => ({requests: 2, steps: 4, limits: {requests: 100, steps: 200}, template: null, block_origins: {},
    cycle_timings: [], findings: [], id, machine: 'box-a', start_session: `s-${id}`, status: 'complete', ...fields});
  const passing = () => [exec('hermes --version', 0, 'hermes 1.4.0'), exec('hermes config check', 0, 'ok'),
    exec('claude --version', 0, '2.1.0 (Claude Code)'), exec('claude doctor', 1, 'advisory warning'), exec('codex --version', 0, 'codex-cli 0.46.0')];
  const failedRun = id => task(id, {verdict: 'Handed over with findings', goal: fixtures.guidedGoal, ...service(true),
    completed: [exec('hermes --version', 0, 'hermes 1.4.0'), exec('hermes config check', 1, 'broken config')]});
  const points = (list, more = {}) => ({known: true, points: list, more: 0, free_kib: 900000, leftover: 0, interrupted: null,
    rollback: null, unsettled: null, relist: false, ...more});
  const openList = report => {
    send(report);
    if (screen() === 'ai-chat') q('#v1-chat-typed').click();
    else if (screen() === 'ai-gate') q('#v1-typed').click();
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
  return {q, qa, visible, screen, check, message, posted, asks, ask, answer, send, base, health, exec, service, task, passing,
    failedRun, points, openServer, toHome, card, cardPill, trigger, startButton, startRequest, verifyPill, tick, guard, touch, saveGuided,
    rollBack, restored, setGeneration, listed, relock};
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
    check(picked.join() === 'hermes', `the default pick is the mobile assistant alone: ${picked}`);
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
    const live = {identity: 's-run', session_state: 'active', bound_set: ['box-a'], goal: {text: started.goal}};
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

  // The card keeps the outcome of its own rollback: verified answers the failed run; refused and
  // unreadable results stay stated.
  'rollback-outcome'(kit) {
    const {q, check, send, base, openServer, failedRun, points, rollBack, answer, cardPill, trigger, restored, card, ask} = kit;
    const {point, newer, safety} = fixtures;
    openServer(base({tasks: [failedRun('o1')]}), points([point]));
    answer(rollBack(point.name), {settled: 'done', outcome: restored(point.name, 'verified'),
      view: points([safety, point], {rollback: {name: point.name, safety: safety.name, verdict: {kind: 'verified'}}})});
    check(cardPill() === 'Rolled back · verified' && !trigger(), `a verified rollback is not recommended again: ${cardPill()}`);
    check(q('#m2-machine-live').textContent !== 'Needs attention', 'a verified rollback answers the failed run');
    // The next run saved its own point; the journal of the earlier rollback does not answer it.
    const journal = {rollback: {name: point.name, safety: safety.name, verdict: {kind: 'verified'}}};
    send(base({tasks: [{...failedRun('o2'), goal: fixtures.newerGoal}]}));
    q('#m11-points-refresh').click();
    kit.health();
    answer(ask('list'), {settled: 'done', outcome: {kind: 'listed'}, view: points([newer, safety, point], journal)});
    answer(rollBack(newer.name), {settled: 'done', outcome: {kind: 'refused', reason: {kind: 'no_point'}}, view: points([newer, point], journal)});
    q('#m11-approve-no').click();
    check(cardPill() === 'Rollback refused', `a refusal stays on the card: ${cardPill()}`);
    check(card().querySelector('[data-rollback-failure]')?.textContent.includes('no longer on the server'), 'the refusal says why');
    q('#m11-points-refresh').click();
    answer(ask('list'), {settled: 'done', outcome: {kind: 'listed'}, view: points([newer, point], journal)});
    check(cardPill() === 'Rollback refused' && trigger()?.dataset.guidedRollback === newer.name, 'a list refresh keeps the refusal');
    answer(rollBack(newer.name), {settled: 'done', outcome: {kind: 'failed', why: 'garbled'}, view: points([newer, point], journal)});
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
    check(preview.ask.want.tools.map(tool => tool.id).join() === 'hermes,claude-code', 'the snapshot covers the picks');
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

  // The whole path with the real Start and End controls, then a rollback that answers running,
  // then partial.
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

  // A journaled rollback of another run's point does not take over this run's card.
  'journal-other-run'(kit) {
    const {check, base, openServer, failedRun, points, trigger, cardPill} = kit;
    const {point, older, safety} = fixtures;
    openServer(base({tasks: [failedRun('j')]}), points([older, point],
      {rollback: {name: older.name, safety: safety.name, verdict: {kind: 'incomplete', reverted: true}}}));
    check(cardPill() === 'Action recommended' && trigger()?.dataset.guidedRollback === point.name,
      `this run's own point is offered: ${cardPill()} / ${trigger()?.dataset.guidedRollback}`);
  },

  // A guided run that passed is not healthy once a later rollback to another point finished
  // incomplete; its card still offers only the run's own point.
  'journal-later-rollback'(kit) {
    const {q, check, base, openServer, points, trigger, task, service, passing} = kit;
    const {point, older, safety} = fixtures;
    openServer(base({tasks: [task('p', {verdict: fixtures.delivered, goal: fixtures.guidedGoal, ...service(true), completed: passing()})]}),
      points([older, point], {rollback: {name: older.name, safety: safety.name, verdict: {kind: 'incomplete', reverted: true}}}));
    check(q('#m2-machine-live').textContent === 'Needs attention' && trigger()?.dataset.guidedRollback === point.name,
      `a later incomplete rollback warns: ${q('#m2-machine-live').textContent} / ${trigger()?.dataset.guidedRollback}`);
  },

  // A run that lacked a decisive check stays unconfirmed when its report becomes a summary; a run
  // whose full report passed stays healthy.
  'summary-unconfirmed'(kit) {
    const {q, check, send, base, openServer, task, service, exec, points} = kit;
    const goal = fixtures.hermesGoal;
    const summary = id => ({summary: true, id, revision: 1, start_session: `s-${id}`, machine: 'box-a', status: 'complete', goal,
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
  // is refused, until a later run passes its checks.
  'manual-incomplete-after-lock'(kit) {
    const {q, check, send, base, openServer, task, service, passing, points, ask, answer, restored, rollBack, cardPill, trigger} = kit;
    const {point, safety} = fixtures;
    const live = () => q('#m2-machine-live').textContent;
    const manual = id => base({tasks: [task(id, {verdict: fixtures.delivered, goal: fixtures.manualGoal, ...service(true), completed: passing().slice(0, 2)})]});
    const journal = points([safety, point], {rollback: {name: point.name, safety: safety.name, verdict: {kind: 'incomplete', reverted: true}}});
    openServer(manual('m1'), points([point]));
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
    send(manual('m2'));
    check(live() === 'Healthy' && !cardPill(), `a later run that passed answers it: ${live()} / ${cardPill()}`);
    send({...base(), state: 'locked'});
    openServer(manual('m2'), journal);
    check(live() === 'Healthy' && !cardPill(), `it stays answered after a lock: ${live()} / ${cardPill()}`);
  },

  // The Servers list warns of an incomplete rollback right after an unlock, with no server opened: from
  // the saved record at once, and from the vault's own view when that record is gone.
  'servers-list-after-lock'(kit) {
    const {check, send, base, openServer, task, service, passing, points, asks, answer, toHome, tick, listed, relock} = kit;
    const {point, safety} = fixtures;
    const manual = id => base({tasks: [task(id, {verdict: fixtures.delivered, goal: fixtures.manualGoal, ...service(true), completed: passing().slice(0, 2)})]});
    const last = verdict => points([safety, point], {rollback: {name: point.name, safety: safety.name, verdict}});
    const incomplete = last({kind: 'incomplete', reverted: true});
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
    check(listed() === 'Checking…', `a failed read claims nothing either: ${listed()}`);
    check(asks('view').length === views + 1, 'a failed read is not repeated at once');
    tick(16000);
    kit.health();
    check(asks('view').length === views + 2, 'the timer repeats it');
    answer(asks('view').at(-1), {view: incomplete});
    check(listed() === 'Needs attention', `the vault's view alone brings the warning: ${listed()}`);
    // A later run that passed its checks clears it, and it stays cleared.
    send(manual('m2'));
    check(listed() === 'Healthy', `a later run that passed clears the list: ${listed()}`);
    relock(manual('m2'));
    check(listed() === 'Checking…', `an answered rollback does not warn after a lock: ${listed()}`);
    answer(asks('view').at(-1), {view: incomplete});
    check(listed() === 'Healthy', `the answered journal entry does not warn again: ${listed()}`);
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
    check(listed() === 'Healthy', `the vault's view makes it healthy: ${listed()}`);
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
    check(status() === 'Checking…' && others().length === before, `a failed read claims nothing: ${status()}`);
    tick(16000);
    health();
    check(others().length === before + 1, 'the page asks for the other server’s view again');
    answer(others().at(-1), {view: points([])});
    check(status() === 'Healthy', `its view makes it healthy: ${status()}`);
  },

  // A rollback on a server whose runs left the report is recorded without one. A repair that starts
  // later answers it once it passes, not while it runs.
  'servers-list-aged-out'(kit) {
    const {check, send, base, openServer, task, service, passing, points, toHome, screen, asks, answer, listed, relock} = kit;
    const {point, safety} = fixtures;
    const run = id => task(id, {verdict: fixtures.delivered, goal: fixtures.manualGoal, ...service(true), completed: passing().slice(0, 2)});
    const [box] = base().poc_targets;
    const aged = base({poc_targets: [{...box, latest_work: {status: 'complete', verdict: fixtures.delivered}}]});
    openServer(base({tasks: [run('a1')]}), points([safety, point]));
    toHome();
    relock(aged);
    const incomplete = points([safety, point], {rollback: {name: point.name, safety: safety.name, verdict: {kind: 'incomplete', reverted: true}}});
    answer(asks('view').at(-1), {view: incomplete});
    check(listed() === 'Needs attention', `the list warns with only a status and verdict: ${listed()}`);
    relock(aged);
    check(listed() === 'Needs attention', `it warns right after another unlock: ${listed()}`);
    // The earlier run coming back in full is not a later one.
    send(base({tasks: [run('a1')]}));
    check(listed() === 'Needs attention', `an earlier run does not answer it: ${listed()}`);
    relock(aged);
    const live = {identity: 's-a2', session_state: 'active', bound_set: ['box-a'], goal: {text: fixtures.manualGoal}};
    send(base({sessions: [live], tasks: [{...run('a2'), status: 'running', verdict: null}]}));
    send(base({sessions: [live], tasks: [run('a2')]}));
    send(base({tasks: [run('a2')]}));
    if (screen() !== 'home') toHome();
    check(listed() === 'Checking…', `a later repair that passed ends the warning: ${listed()}`);
    answer(asks('view').at(-1), {view: incomplete});
    check(listed() === 'Healthy', `the vault's view does not bring it back: ${listed()}`);
  },

  // A rollback whose reply is lost when the worker is replaced settles from the next fresh view.
  'pending-worker-change'(kit) {
    const {check, send, base, openServer, failedRun, points, rollBack, cardPill, health, asks, answer, setGeneration} = kit;
    const {point, safety} = fixtures;
    openServer(base({tasks: [failedRun('w')]}), points([point]));
    rollBack(point.name);
    check(cardPill() === 'Rolling back…', `pending while the step runs: ${cardPill()}`);
    const views = asks('view').length;
    setGeneration('2');
    send(base({tasks: [failedRun('w')]}));
    health();
    check(asks('view').length > views, 'the replaced worker is asked for a fresh view');
    answer(asks('view').at(-1), {view: points([safety, point], {rollback: {name: point.name, safety: safety.name, verdict: {kind: 'verified'}}})});
    check(cardPill() === 'Rolled back · verified', `the journal's result settles the card: ${cardPill()}`);
  },

  // A worker error without a view leaves the rollback pending. The page then asks for a fresh view by
  // itself, with no tap, and that view settles the card.
  'pending-stale-listing'(kit) {
    const {check, base, openServer, failedRun, points, rollBack, cardPill, trigger, answer, health, asks, tick} = kit;
    const {point} = fixtures;
    openServer(base({tasks: [failedRun('l')]}), points([point]));
    const run = rollBack(point.name);
    const [views, lists] = [asks('view').length, asks('list').length];
    answer(run, {error: 'The app could not save the result.'});
    check(cardPill() === 'Rolling back…' && !trigger(), `an answer without a view stays pending: ${cardPill()}`);
    tick(1000);
    health();
    check(asks('view').length === views + 1, 'the page asks for a fresh view by itself');
    tick(1000);
    check(asks('view').length === views + 1, 'one view is asked for at a time');
    answer(asks('view').at(-1), {error: 'The app is busy.'});
    check(cardPill() === 'Rolling back…', `another error stays pending: ${cardPill()}`);
    tick(16000);
    health();
    check(asks('view').length === views + 2, 'the view is asked for again');
    answer(asks('view').at(-1), {view: points([point])});
    check(cardPill() === 'Rollback result unknown' && trigger()?.dataset.guidedRollback === point.name && !trigger().disabled,
      `a fresh view with no result settles it as unknown, with a retry: ${cardPill()}`);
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
    answer(rollBack(point.name), {settled: 'done', outcome: restored(point.name, 'verified', {checks: [
      {tool: 'hermes', command: 'hermes config check', passed: true, required: true},
      {tool: 'claude-code', command: 'claude doctor', passed: false, required: false}]}),
    view: points([safety, point], {rollback: {name: point.name, safety: safety.name, verdict: {kind: 'verified'}}})});
    const text = card()?.textContent ?? '';
    check(cardPill() === 'Rolled back · verified' && text.includes('the required checks passed') && text.includes('not required: claude doctor'),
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
    answer(rollBack(point.name), {settled: 'done', outcome: restored(point.name, 'partial', {npm: [
      {package: 'openclaw', version: '2026.12.1', installed: true}, {package: '@openai/codex', version: '0.46.0', installed: false}]}),
    view: points([safety, point], {rollback: {name: point.name, safety: safety.name, verdict: {kind: 'partial'}}})});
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
    // A point saved since then is the later step: the list no longer repeats the rollback.
    send({...base(), state: 'locked'});
    openServer(base({tasks: [failedRun('r')]}), journal([], {saved_since: true}));
    check(!list().querySelector('.pill') && cardPill() === 'Rollback partial', `a later save is not answered by the rollback: ${list().textContent}`);
  },

  // One page: a verified rollback, then a partial one whose reply is lost. Whatever brings the
  // journal's result, neither card keeps the first one's green label.
  'lost-reply-after-verified'(kit) {
    const {q, check, base, openServer, failedRun, points, rollBack, restored, answer, asks, ask, tick, health, card, cardPill} = kit;
    const {point, safety} = fixtures;
    const second = '20261223T030000Z-5afe0002';
    const verified = points([safety, point], {rollback: {name: point.name, safety: safety.name, verdict: {kind: 'verified'}, checks: [], npm: []}});
    const journal = (safetyName, verdict, version) => points([{...safety, name: safetyName}, safety, point], {rollback: {name: point.name, safety: safetyName, verdict,
      checks: [], npm: version ? [{package: '@openai/codex', version, installed: false}] : []}});
    const list = () => q('#m11-points-state');
    const pill = () => list().querySelector('.pill')?.textContent;
    openServer(base({tasks: [failedRun('v')]}), points([point]));
    answer(rollBack(point.name), {settled: 'done', outcome: restored(point.name, 'verified'), view: verified});
    check(cardPill() === 'Rolled back · verified' && pill() === 'Rolled back · verified', `the first rollback is verified: ${cardPill()} / ${pill()}`);
    q(`[data-rollback="${point.name}"]`).click();
    answer(ask('preview'), {approval: ['Restore.'], step: {kind: 'restore', name: point.name}});
    q('#m11-approve-yes').click();
    health();
    // No answer ever comes: the page gives up on it and reads the vault's own view.
    const views = asks('view').length;
    tick(401000);
    health();
    check(cardPill() === 'Rolling back…' && !pill(), `nothing is claimed while the result is missing: ${cardPill()} / ${pill()}`);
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
    const at = ['Step 1 (Pre-change restore point):', 'Step 2 (Install and configure):', 'Step 3 (Verify checks and services):']
      .map(text => started?.goal?.indexOf(text) ?? -1);
    check(started?.machine === 'box-a' && at[0] > 0 && at[1] > at[0] && at[2] > at[1] &&
      started.goal.includes(`Verified restore point ${point.name}`) && started.goal.includes('Hermes, Codex'),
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
    answer(ask('recover'), {settled: 'done', outcome: restored(point.name, 'partial',
      {npm: [{package: '@openai/codex', version: '0.46.0', installed: false}]}), view: points([fixtures.safety, point],
      {rollback: {name: point.name, safety: fixtures.safety.name, verdict: {kind: 'partial'}}})});
    check(cardPill() === 'Rollback partial' && card().textContent.includes('@openai/codex@0.46.0'), `partial is stated: ${cardPill()}`);
    guard('partial rollback');
  },
};

// Controls run in both themes; the rest in dark only.
const bothThemes = new Set(['standard-install-guided', 'start-end-flow']);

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
  'default-pick': ["item.role === 'default mobile assistant'", "item.id === 'openclaw'"],
  'advisory-exception': ['for (const check of item.checks.filter(check => !item.advisory?.includes(check)))', 'for (const check of item.checks)'],
  'version-check': ['for (const check of item.checks.filter(', 'for (const check of item.checks.slice(1).filter('],
  'step-order': ['${step1}\\n${step2}\\n${step3}', '${step2}\\n${step1}\\n${step3}'],
  'bound-point': ['const point = name ? verified.find(item => item.name === name) : undefined;', 'const point = verified[0];'],
  'pending-outcome': ["if (record?.state === 'pending') {", 'if (false) {'],
  'outcome-first': ['} else if (record?.state && rollbackLabels[record.state]) {', '} else if (false) {'],
  'unavailable-evidence': [": !commands || reads === 'unavailable' ? 'unavailable'", ": !commands || reads === 'unavailable' ? 'failed'"],
  'credential-scope': ['including any sign-in tokens, API keys and .env files kept there', 'as they are'],
  'npm-leaves': ['an npm tool that was not installed when the point was saved stays installed', 'nothing'],
  'full-stamp': ['/^(\\d{4}-\\d\\d-\\d\\d)T(\\d\\d:\\d\\d:\\d\\d)Z$/', '/^(\\d{4}-\\d\\d-\\d\\d)T(\\d\\d:\\d\\d)/'],
  'journal-run': ['return last && (bound ? last.name === bound : ', 'return last && (bound ? true : '],
  'manual-journal': ['(bound ? last.name === bound : rollbackLeftOpen(last))', '(bound && last.name === bound)'],
  'later-rollback': ['String(last.safety).slice(0, 16) > bound.slice(0, 16)', 'true'],
  'required-only': ['as they were saved, and the required checks passed.\'', "as they were saved, and every check that passed when the point was saved passes again.'"],
  'neutral-failures': ['Checks that failed but were not required: ', 'Still failing, as when the point was saved: '],
};
const pageMutations = {
  'notice-anywhere': ['interruption-notice', "id('m7-checking').hidden = !waiting();", "id('m7-checking').hidden = !waiting() || view !== 'installing';"],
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
  'manual-warning': ['manual-incomplete-after-lock', "['incomplete', 'unreadable'].includes(journaled))", 'false)'],
  'later-warning': ['journal-later-rollback', 'Boolean(laterOpenRollback(pointsNow(name), currentGoal(name)) ||', 'Boolean('],
  'saved-warning': ['servers-list-after-lock', 'if (!saved && incomplete && !incomplete.answered) {', 'if (false) {'],
  'list-view': ['servers-list-after-lock', "['home', 'machine-detail'].includes(screen) && !waiting() ? targets()", 'false ? targets()'],
  'list-retry': ['servers-list-after-lock', "viewMissing.has(name) && !pointsAsked(name));", "false);"],
  'first-paint': ['servers-list-after-lock', "status[0] === 'Healthy' && !points.has(name) ? ['Checking…', 'rec'] : status", 'status'],
  'switcher-retry': ['switcher-waits-for-view', "(view === 'home' || name !== machine) && viewMissing", "view === 'home' && viewMissing"],
  'cleared-record': ['servers-list-verified-rollback', "|| !shortText(last.name) || !shortText(last.safety)) return undefined;", '|| !shortText(last.name) || !shortText(last.safety)) return saved;'],
  'earlier-run': ['servers-list-aged-out', 'if (!saved.run) return {...saved, run: latest};', ''],
  'answered-rollback': ['manual-incomplete-after-lock', 'return {...saved, answered: true};', 'return saved;'],
  'scheduled-view': ['pending-stale-listing', "const reread = viewMissing.has(machine) || (!open && rollbackFor(machine)?.state === 'pending');", 'const reread = false;'],
  'fresh-view': ['pending-stale-listing', "if (entry?.state !== 'pending' || !view ||", "view ??= points.get(name);\n    if (entry?.state !== 'pending' || !view ||"],
  'journal-reconcile': ['pending-worker-change', 'const settled = last?.name === entry.point && JSON.stringify(last) !== entry.before', 'const settled = false'],
  'partial-label': ['partial-rollback', "return ['Rollback partial', 'warn',", "return ['Rolled back · verified', 'ok',"],
  'journal-list': ['partial-after-reload', '? rollbackResult(saved.rollback) : []', '? [] : []'],
  'kept-result': ['lost-reply-after-verified', '    if (!newer) return;\n', '    return;\n'],
  'journal-status': ['outcome-after-lock', "if (rollbackState(name) === 'verified') return ['Rolled back · verified', 'ok'];", ''],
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
