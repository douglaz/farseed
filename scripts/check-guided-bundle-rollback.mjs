// Verification and negative controls for Guided Standard AI Bundle setup, mandatory pre-change
// restore points, and the truthful One-tap rollback action card.
// Runs completely offline (Node + real headless Chrome against the actual HTML/CSS/boot.js/UI
// modules in dark 390x844 and light 360x644 viewports, zero Rust/Cargo build, zero network).
// Usage: node scripts/check-guided-bundle-rollback.mjs
import assert from 'node:assert/strict';
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {pathToFileURL} from 'node:url';
import {launchBrowser, pageSources, writePage} from './offline-page.mjs';
import {assertMobileLayout, screenProblems} from './serve-browser.mjs';

const delivered = 'Delivered (service and TCP checks only)';
const checksPassed = task => Boolean(task?.verdict?.startsWith('Delivered ('));

// ---------------------------------------------------------------------------------------------
// Phase 1: Pure recipe, guided-bundle, advisory-check, and rollback-assessment controls.
// ---------------------------------------------------------------------------------------------
async function runRecipeControls(mod) {
  const {
    recipes,
    restoreTools,
    toolStates,
    defaultGuidedBundleIds,
    guidedBundleOptions,
    guidedBundleSelection,
    guidedBundleSummary,
    guidedBundleGoal,
    guidedStepStates,
    restorePointScope,
    rollbackAssessment,
    taskDecisiveFailure,
  } = mod;

  assert.ok(Array.isArray(defaultGuidedBundleIds), 'defaultGuidedBundleIds must be exported');
  const expectedDefault = recipes.filter(item => item.role === 'default mobile assistant').map(item => item.id);
  assert.deepEqual(defaultGuidedBundleIds, ['hermes'], 'Hermes is the sole default guided bundle pick');
  assert.deepEqual(defaultGuidedBundleIds, expectedDefault, 'defaultGuidedBundleIds reads directly from recipes');

  // Option list reads every tool and metadata field directly from recipes.
  const defaultOpts = guidedBundleOptions();
  assert.deepEqual(defaultOpts.map(item => item.id), recipes.map(item => item.id));
  for (const recipe of recipes) {
    const opt = defaultOpts.find(item => item.id === recipe.id);
    assert.equal(opt.name, recipe.name);
    assert.equal(opt.role, recipe.role);
    assert.equal(opt.selected, recipe.id === 'hermes');
    assert.equal(opt.defaultSelected, recipe.id === 'hermes');
    assert.equal(opt.service, recipe.service ?? null);
    assert.deepEqual(opt.checks, recipe.checks);
    assert.deepEqual(opt.advisory, recipe.advisory ?? []);
    assert.deepEqual(opt.preserve, recipe.preserve);
    assert.deepEqual(opt.settings, recipe.settings);
  }

  // Multi-tool selection preserves recipe order and falls back to default on empty input.
  assert.deepEqual(guidedBundleSelection(['codex', 'hermes', 'claude-code']).map(item => item.id), ['hermes', 'claude-code', 'codex']);
  assert.deepEqual(guidedBundleSelection([]).map(item => item.id), ['hermes']);

  // Plain-English summary reflects selected tools, pre-change restore point, and operator-approval boundary.
  const summary = guidedBundleSummary(['hermes', 'claude-code', 'codex']);
  assert.match(summary.headline, /Hermes \(default mobile assistant\) \+ Claude Code, Codex/);
  assert.match(summary.installSummary, /Hermes, Claude Code, Codex/);
  assert.match(summary.installSummary, /hermes\.service/);
  assert.match(summary.restorePointSummary, /pre-change restore point/i);
  assert.ok(summary.restorePointSummary.includes('~/.hermes/config.yaml') && summary.restorePointSummary.includes('~/.claude/') && summary.restorePointSummary.includes('~/.codex/config.toml'));
  assert.match(summary.approvalSummary, /sign-in, API keys, credentials.*operator-approved/i);
  assert.match(summary.approvalSummary, /never read, printed or copied/i);
  assert.equal(summary.steps.length, 3);
  assert.deepEqual(summary.restoreSpec, restoreTools(['hermes', 'claude-code', 'codex']));

  // Deterministic step-structured goal prompt.
  const boundPoint = {name: '20261222T230000Z-a1b2c3d4', created_utc: '2026-12-22T23:00:00Z', tools: ['hermes', 'claude-code'], verified: true};
  const goalA = guidedBundleGoal('bundle', ['claude-code', 'hermes'], 'Keep port 8080.', {restorePoint: boundPoint});
  const goalB = guidedBundleGoal('bundle', ['hermes', 'claude-code'], 'Keep port 8080.', {restorePoint: boundPoint});
  assert.equal(goalA, goalB, 'guidedBundleGoal is deterministic regardless of input order');
  assert.ok(goalA.startsWith('Install and configure these selected tools on this machine: Hermes, Claude Code. Configure Hermes as the default mobile assistant.'));
  const step1Pos = goalA.indexOf('Step 1 (Pre-change restore point):');
  const step2Pos = goalA.indexOf('Step 2 (Install and configure):');
  const step3Pos = goalA.indexOf('Step 3 (Verify checks and services):');
  assert.ok(step1Pos > 0 && step2Pos > step1Pos && step3Pos > step2Pos, 'steps appear in strict order 1 -> 2 -> 3');
  assert.ok(goalA.includes(boundPoint.name) && goalA.includes('2026-12-22 23:00 UTC'), 'goal names bound pre-change restore point');
  assert.ok(goalA.includes('Ask the operator before any sign-in, API key or credential entry'), 'goal preserves operator approval boundary');
  assert.ok(goalA.includes('claude doctor (advisory only)'), 'goal marks advisory checks accurately');
  assert.ok(goalA.includes('systemctl is-active hermes.service'), 'goal verifies service units');
  assert.ok(goalA.includes('Recipes (official sources):'));
  assert.ok(goalA.endsWith('\n\nAdditional instructions: Keep port 8080.'));
  // Unselected recipes must not leak into the goal.
  const openclaw = recipes.find(item => item.id === 'openclaw');
  assert.ok(!goalA.includes(openclaw.install) && !goalA.includes(openclaw.service), 'unselected recipe commands are excluded');

  const upgradeGoal = guidedBundleGoal('manage', ['hermes', 'openclaw']);
  assert.ok(upgradeGoal.startsWith('Review these tools already on this machine: Hermes, OpenClaw.'));
  assert.ok(upgradeGoal.includes('Step 1 (Pre-change restore point):') && upgradeGoal.includes('Step 2 (Review and upgrade):'));
  assert.ok(upgradeGoal.includes(openclaw.upgrade));

  // Advisory check failure must NOT withdraw proof; decisive check or service failure MUST.
  const makeExec = (command, exit_status, stdout = '') => [
    'call-' + command,
    {name: 'exec', arguments: {machine: 'box-a', command}},
    {content: {exit_status, stdout}},
  ];
  const advisoryOnlyTask = {
    machine: 'box-a',
    verdict: delivered,
    read_plan: [{kind: 'running', service: {name: 'hermes'}}],
    verification: [{command: "systemctl is-active -- 'hermes'.service", observation: {kind: 'running', value: true}}],
    completed: [
      makeExec('hermes --version', 0, 'hermes 1.4.0'),
      makeExec('hermes config check', 0, 'ok'),
      makeExec('claude --version', 0, '2.1.0 (Claude Code)'),
      makeExec('claude doctor', 1, 'advisory warning'),
    ],
  };
  const statesAdvisory = toolStates([advisoryOnlyTask], checksPassed);
  assert.equal(statesAdvisory.find(item => item.id === 'hermes').how, 'service');
  assert.equal(statesAdvisory.find(item => item.id === 'claude-code').how, 'cli', 'advisory check failure never withdraws proof');
  assert.equal(taskDecisiveFailure(advisoryOnlyTask, checksPassed), false);
  const stepOk = guidedStepStates({
    connected: true, hasTarget: true, restorePoint: boundPoint, task: advisoryOnlyTask, action: 'bundle', health: {kind: 'ok'}, checksPassed,
  });
  assert.equal(stepOk.passed, true);
  assert.deepEqual(stepOk.restorePoint, ['Saved · verified', 'ok']);
  assert.deepEqual(stepOk.verify, ['Passed', 'ok']);

  // Decisive config check failure withdraws proof and fails verification.
  const failedConfigTask = {
    ...advisoryOnlyTask,
    completed: [
      makeExec('hermes --version', 0, 'hermes 1.4.0'),
      makeExec('hermes config check', 1, 'invalid yaml'),
    ],
  };
  assert.equal(taskDecisiveFailure(failedConfigTask, checksPassed), true);
  const stepBad = guidedStepStates({
    connected: true, hasTarget: true, restorePoint: boundPoint, task: failedConfigTask, action: 'bundle', health: {kind: 'ok'}, checksPassed,
  });
  assert.equal(stepBad.passed, false);
  assert.deepEqual(stepBad.verify, ['Review findings', 'warn']);

  // Service down observation withdraws proof and fails verification.
  const serviceDownTask = {
    ...advisoryOnlyTask,
    verification: [{command: "systemctl is-active -- 'hermes'.service", observation: {kind: 'running', value: false}}],
  };
  assert.equal(taskDecisiveFailure(serviceDownTask, checksPassed), true);

  // Rollback assessment: hidden when healthy, surfaced with exact pre-change restore point when degraded/failed.
  const pointsView = {points: [boundPoint]};
  assert.equal(rollbackAssessment({
    task: advisoryOnlyTask, health: {kind: 'ok'}, pointsView, toolStatesList: statesAdvisory, boundPointName: boundPoint.name, checksPassed,
  }).show, false, 'healthy run hides rollback card');

  const degradedAssess = rollbackAssessment({
    task: failedConfigTask, health: {kind: 'attention', problems: ['Hermes is not running']},
    pointsView, toolStatesList: statesAdvisory, boundPointName: boundPoint.name, checksPassed,
  });
  assert.equal(degradedAssess.show, true);
  assert.equal(degradedAssess.boundToRun, true);
  assert.equal(degradedAssess.point.name, boundPoint.name);
  assert.deepEqual(degradedAssess.scope.services, ['hermes.service']);
  assert.ok(degradedAssess.scope.settings.includes('~/.hermes/config.yaml') && degradedAssess.scope.settings.includes('~/.claude/'));
  assert.deepEqual(restorePointScope(['hermes', 'openclaw']).services, ['hermes.service', 'openclaw.service']);

  const failedRollbackAssess = rollbackAssessment({
    task: advisoryOnlyTask, health: {kind: 'ok'}, pointsView, toolStatesList: statesAdvisory,
    boundPointName: boundPoint.name, rollbackFailure: {point: boundPoint.name, reason: 'These checks failed: hermes config check.'}, checksPassed,
  });
  assert.equal(failedRollbackAssess.show, true);
  assert.equal(failedRollbackAssess.tone, 'err');
  assert.equal(failedRollbackAssess.failedRollback, true);
  assert.match(failedRollbackAssess.failureMessage, /hermes config check/);
}

// ---------------------------------------------------------------------------------------------
// Phase 2: Real-DOM headless Chrome flow (dark 390x844 + light 360x644).
// ---------------------------------------------------------------------------------------------
function browserScenario() {
  const q = selector => document.querySelector(selector);
  const qa = selector => [...document.querySelectorAll(selector)];
  const visible = node => Boolean(node?.checkVisibility());
  const screen = () => document.body.dataset.screen;
  const check = (ok, message) => { if (!ok) throw Error(message); };
  const delivered = 'Delivered (service and TCP checks only)';

  const guard = label => {
    const current = assertMobileLayout();
    check(document.documentElement.scrollWidth <= innerWidth, `${label}: horizontal overflow on ${current}`);
    const problems = screenProblems();
    check(!problems.length, `${label}: ${problems.join('; ')}`);
    const primaries = qa('button.primary').filter(visible);
    check(primaries.length <= 1, `${label}: ${primaries.length} visible primary buttons`);
  };
  const touchTarget = (node, label) => {
    check(visible(node), `${label}: not visible`);
    const height = node.getBoundingClientRect().height;
    check(height >= 48, `${label}: touch target height ${height.toFixed(1)}px < 48px`);
  };
  const message = data => workers.at(-1).onmessage({data});
  const send = report => {
    if (report.state === 'unlocked') message({fleet_vault: report.vault ?? 'A'.repeat(22)});
    const {state, vault, ...rest} = structuredClone(report);
    message({store: {store_state: state, ...rest}});
  };
  const posted = () => window.postedToWorker;
  const unwrap = item => item?.request ?? item;
  const base = () => ({
    holdings_stamp: 1, state: 'unlocked', lifecycle_state: 'running', lifecycle_generation: '1', vault: 'A'.repeat(22),
    seed_backup_stage: 'inactive', seed_backup_owed: false, seed_backup_completion: 'completed',
    poc_configuration: {key_set: true, endpoint: 'https://ai.example/v1', model: 'm'},
    credit: {account: true, can_start: true, balance: 1.0},
    poc_targets: [{machine: 'box-a', host: 'box-a.lan', port: 22, user: 'farseed', pin: 'SHA256:' + 'A'.repeat(43)}],
    sessions: [], tasks: [], setup: [],
  });
  const exec = (command, exit_status, stdout = '') => [
    'call-' + Math.random().toString(36).slice(2, 8),
    {name: 'exec', arguments: {machine: 'box-a', command}},
    {content: {exit_status, stdout, stderr: '', job: 'job-' + Math.random().toString(36).slice(2, 8)}},
  ];
  const taskBase = {
    requests: 2, steps: 4, limits: {requests: 100, steps: 200},
    template: null, block_origins: {}, cycle_timings: [], findings: [],
  };
  const point = {
    name: '20261222T230000Z-a1b2c3d4',
    created_utc: '2026-12-22T23:00:00Z',
    tools: ['hermes', 'claude-code', 'codex'],
    bytes: 40960,
    verified: true,
    before_rollback: false,
  };
  const healthyReading = {
    checked_utc: Math.floor(Date.now() / 1000),
    state: 'read', load1: 15, cores: 2, mem_total: 4096, mem_available: 2048,
    disk_total: 1000, disk_available: 700, uptime_secs: 7200,
    units: [{unit: 'hermes', active: true, enabled: true}], failed_units: [],
  };
  const degradedReading = {
    ...healthyReading,
    units: [{unit: 'hermes', active: false, enabled: true}],
    failed_units: ['hermes.service'],
  };
  const lastRestoreReq = () => posted().map(item => unwrap(item)?.restore_points).filter(Boolean).at(-1);
  const respondHealth = reading => {
    const req = posted().map(item => unwrap(item)?.server_health).filter(Boolean).at(-1);
    if (req) message({server_health: {generation: '1', request: req.request, health: reading}});
  };

  message({harness_ready: 'guided-controls'});
  send(base());
  // Open machine-a directly from home/chat.
  if (screen() === 'ai-chat') q('#v1-chat-typed').click();
  else if (screen() === 'ai-gate') q('#v1-typed').click();
  check(screen() === 'home', `expected home, got ${screen()}`);
  q('[data-machine-name="box-a"]').click();
  check(screen() === 'machine-detail', `expected machine-detail, got ${screen()}`);
  respondHealth(healthyReading);
  // Answer initial view request for restore points (empty initially).
  const initialPointsReq = lastRestoreReq();
  if (initialPointsReq) message({restore_points: {generation: '1', request: initialPointsReq.request, view: {points: []}}});
  guard('initial machine-detail with guided bundle');

  // 1. Default Hermes pre-selected, others optional, all >= 48px touch targets.
  check(visible(q('#guided-bundle')), 'guided bundle card is visible');
  const picks = qa('[data-guided-tool]');
  check(picks.length === 5, `expected 5 recipe picks, got ${picks.length}`);
  for (const btn of picks) {
    touchTarget(btn, `guided pick ${btn.dataset.guidedTool}`);
    const expected = btn.dataset.guidedTool === 'hermes' ? 'true' : 'false';
    check(btn.getAttribute('aria-pressed') === expected, `default aria-pressed for ${btn.dataset.guidedTool} was ${btn.getAttribute('aria-pressed')}`);
  }
  touchTarget(q('#guided-start'), 'Start guided setup button');

  // Attempting to unselect the last remaining tool keeps Hermes selected and warns.
  q('[data-guided-tool="hermes"]').click();
  check(q('[data-guided-tool="hermes"]').getAttribute('aria-pressed') === 'true', 'cannot unselect last tool');
  check(q('#guided-notice')?.textContent.includes('Keep at least one tool selected'), 'notice shown for empty selection');

  // Add Claude Code and Codex via one-tap toggles.
  q('[data-guided-tool="claude-code"]').click();
  q('[data-guided-tool="codex"]').click();
  guard('guided bundle after multi-tool selection');
  const summaryText = q('#guided-summary').textContent;
  check(summaryText.includes('Hermes, Claude Code, Codex'), `summary lists chosen tools: ${summaryText}`);
  check(summaryText.includes('pre-change restore point') && summaryText.includes('~/.hermes/config.yaml'), 'summary describes pre-change restore point');
  check(summaryText.includes('operator-approved') && summaryText.includes('never read, printed or copied'), 'summary states operator-approval boundary');

  // 2. Start guided setup -> mandatory pre-change M11 restore point approval (skip hidden!).
  q('#guided-start').click();
  check(q('#m11-approve').open, 'mandatory restore-point dialog opened');
  check(!visible(q('#m11-approve-skip')), 'skip button is hidden for mandatory pre-change restore point');
  const previewReq = lastRestoreReq();
  check(previewReq?.ask?.kind === 'preview' && previewReq.ask.want?.kind === 'snapshot', 'preview snapshot request posted');
  check(JSON.stringify(previewReq.ask.want.tools.map(t => t.id)) === JSON.stringify(['hermes', 'claude-code', 'codex']),
    `snapshot covers selected tools: ${JSON.stringify(previewReq.ask.want.tools.map(t => t.id))}`);

  // Preview ready -> confirm save.
  message({
    restore_points: {
      generation: '1',
      request: previewReq.request,
      approval: ['Save ~/.hermes/, ~/.claude/, ~/.codex/ and hermes.service before changes.'],
      step: {kind: 'snapshot', id: 'step-snap-1'},
    },
  });
  touchTarget(q('#m11-approve-yes'), 'Save and continue button');
  guard('mandatory restore point approval dialog');
  q('#m11-approve-yes').click();
  const runSnapReq = lastRestoreReq();
  check(runSnapReq?.ask?.kind === 'run' && runSnapReq.ask.step?.id === 'step-snap-1', 'snapshot run posted');

  // Verified restore point returned -> transitions to installing with 4-step progress and guided goal.
  message({
    restore_points: {
      generation: '1',
      request: runSnapReq.request,
      settled: 'done',
      outcome: {kind: 'saved', verified: true, name: point.name, created_utc: point.created_utc, bytes: point.bytes, files: 12},
      view: {points: [point]},
    },
  });
  check(!q('#m11-approve').open && screen() === 'installing', `transitioned to installing after verified snapshot (got ${screen()})`);
  guard('installing screen with bound pre-change restore point');
  const rpPill = q('#m2-progress [data-guided-step="restore-point"] .pill');
  check(visible(rpPill) && rpPill.textContent === 'Saved · verified', `expected Saved · verified pill, got ${rpPill?.textContent}`);
  const goalTextShown = q('#m2-goal-text').textContent;
  check(goalTextShown.includes('Step 1 (Pre-change restore point):') && goalTextShown.includes(point.name), 'guided goal binds exact restore point');
  check(goalTextShown.includes('Step 2 (Install and configure):') && goalTextShown.includes('Ask the operator before any sign-in'), 'guided goal includes operator approval boundary');
  check(goalTextShown.includes('Step 3 (Verify checks and services):') && goalTextShown.includes('claude doctor (advisory only)'), 'guided goal includes checks and advisory rule');

  // 3. Stalled/paused bundle run surfaces One-tap rollback card on installing, requiring session end first.
  const liveSession = {identity: 'sess-1', session_state: 'active', bound_set: ['box-a'], goal: {text: goalTextShown}};
  const pausedTask = {
    ...taskBase,
    id: 'task-1', machine: 'box-a', start_session: 'sess-1', status: 'paused',
    goal: goalTextShown, pause_reason: 'Waiting on operator approval', completed: [], verification: [],
  };
  send({...base(), sessions: [liveSession], tasks: [pausedTask]});
  guard('installing screen paused with one-tap rollback card');
  check(visible(q('#work-rollback-card')), 'rollback card appears on paused bundle run');
  check(q('#work-rollback-card [data-rollback-point]').textContent.includes(point.name), 'rollback card shows exact restore point name');
  check(q('#work-rollback-card [data-rollback-scope]').textContent.includes('hermes.service'), 'rollback card lists restored service unit');
  check(q('#work-rollback-card [data-guided-rollback]').disabled, 'rollback trigger disabled while session is still open');

  // 4. Failed bundle run + degraded health on machine-detail -> prominent One-tap rollback card.
  const failedTask = {
    ...taskBase,
    id: 'task-1', machine: 'box-a', start_session: 'sess-1', status: 'complete',
    verdict: 'Handed over with findings', goal: goalTextShown,
    read_plan: [{kind: 'running', service: {name: 'hermes'}}],
    verification: [{command: "systemctl is-active -- 'hermes'.service", observation: {kind: 'running', value: false}}],
    completed: [
      exec('hermes --version', 0, 'hermes 1.4.0'),
      exec('hermes config check', 1, 'broken config'),
    ],
  };
  send({...base(), sessions: [], tasks: [failedTask]});
  q('#m4-back').click();
  check(screen() === 'machine-detail', 'returned to machine-detail');
  respondHealth(degradedReading);
  guard('machine-detail degraded with one-tap rollback card');
  check(q('#m2-machine-live').textContent === 'Needs attention', 'degraded server never claims Healthy');
  check(visible(q('#rollback-card')), 'one-tap rollback card visible on machine-detail');
  check(q('#rollback-card [data-rollback-point]').textContent.includes('2026-12-22 23:00 UTC')
    && q('#rollback-card [data-rollback-point]').textContent.includes(point.name), 'exact pre-change timestamp & name shown');
  const scopeText = q('#rollback-card [data-rollback-scope]').textContent;
  check(scopeText.includes('~/.hermes/config.yaml') && scopeText.includes('hermes.service'), `exact settings & unit shown: ${scopeText}`);
  const rollbackBtn = q(`#rollback-card [data-guided-rollback="${point.name}"]`);
  touchTarget(rollbackBtn, 'One-tap rollback trigger button');

  // Verify NO restore command has been sent prior to explicit tap.
  const restoreRunsBefore = posted().filter(item => unwrap(item)?.restore_points?.ask?.kind === 'run' && unwrap(item).restore_points.ask.step?.kind === 'restore');
  check(restoreRunsBefore.length === 0, 'rollback never runs before explicit tap');

  // 5. Explicit tap -> rollback FAILS -> UI stays truthful, never hides failure, never claims Healthy.
  rollbackBtn.click();
  const rbPreview1 = lastRestoreReq();
  check(rbPreview1?.ask?.kind === 'preview' && rbPreview1.ask.want?.kind === 'restore' && rbPreview1.ask.want.name === point.name,
    'rollback preview requests exact pre-change restore point');
  message({
    restore_points: {
      generation: '1',
      request: rbPreview1.request,
      approval: [`Restore ${point.name} (Hermes, Claude Code, Codex) and restart hermes.service.`],
      step: {kind: 'restore', id: 'step-rb-fail'},
    },
  });
  touchTarget(q('#m11-approve-yes'), 'Roll back now confirmation button');
  q('#m11-approve-yes').click();
  const rbRun1 = lastRestoreReq();
  check(rbRun1?.ask?.kind === 'run' && rbRun1.ask.step?.id === 'step-rb-fail', 'rollback run posted on explicit confirmation');
  message({
    restore_points: {
      generation: '1',
      request: rbRun1.request,
      settled: 'done',
      outcome: {
        kind: 'restored',
        verdict: {kind: 'incomplete', reverted: false},
        checks: [{command: 'hermes config check', required: true, passed: false}],
      },
      view: {points: [point], rollback: {safety: '20261222T230500Z-deadbeef', verdict: {kind: 'incomplete'}}},
    },
  });
  check(q('#m11-approve').open && q('#m11-approve-state').textContent.includes('hermes config check'),
    'failed rollback shows exact failing check in dialog');
  q('#m11-approve-no').click();
  guard('machine-detail after failed rollback');
  check(q('#m2-machine-live').textContent === 'Needs attention', 'server stays Needs attention after failed rollback');
  check(visible(q('#rollback-card')) && q('#rollback-card').dataset.tone === 'err', 'rollback card stays visible in error state');
  check(q('#rollback-card [data-rollback-failure]').textContent.includes('hermes config check'), 'failed rollback reason stays visible');
  check(!q('#m11-points-state').textContent.includes('Rolled back · verified'), 'never claims verified on failed rollback');

  // A routine refresh/listed response MUST NOT hide the failed rollback state.
  respondHealth(degradedReading);
  q('#m11-points-refresh').click();
  const listReq = lastRestoreReq();
  message({
    restore_points: {
      generation: '1',
      request: listReq.request,
      settled: 'done',
      outcome: {kind: 'listed'},
      view: {points: [point], rollback: {safety: '20261222T230500Z-deadbeef', verdict: {kind: 'incomplete'}}},
    },
  });
  check(visible(q('#rollback-card')) && q('#rollback-card').dataset.tone === 'err',
    'routine list refresh never hides a failed rollback');
  check(q('#m2-machine-live').textContent === 'Needs attention',
    'routine list refresh never turns failed rollback back to Healthy');
  // 6. Retry rollback -> verified completion -> clears rollback failure and reports Rolled back · verified.
  q(`#rollback-card [data-guided-rollback="${point.name}"]`).click();
  const rbPreview2 = lastRestoreReq();
  message({
    restore_points: {
      generation: '1',
      request: rbPreview2.request,
      approval: [`Restore ${point.name} and verify checks.`],
      step: {kind: 'restore', id: 'step-rb-ok'},
    },
  });
  q('#m11-approve-yes').click();
  const rbRun2 = lastRestoreReq();
  const safety = {name: '20261222T230600Z-55667788', created_utc: '2026-12-22T23:06:00Z', tools: point.tools, bytes: 40960, verified: true, before_rollback: true};
  message({
    restore_points: {
      generation: '1',
      request: rbRun2.request,
      settled: 'done',
      outcome: {
        kind: 'restored',
        verdict: {kind: 'verified'},
        checks: [{command: 'hermes config check', required: true, passed: true}],
      },
      view: {points: [safety, point], rollback: {safety: safety.name, verdict: {kind: 'verified'}}},
    },
  });
  check(!q('#m11-approve').open, 'verified rollback closes approval dialog');
  check(q('#m11-points-state .pill').textContent === 'Rolled back · verified', 'verified rollback shows Rolled back · verified');
  // Now send a passing task + healthy reading -> server returns to Healthy and rollback card hides.
  const goodTask = {
    ...taskBase,
    id: 'task-2', machine: 'box-a', start_session: 'sess-2', status: 'complete',
    verdict: delivered, goal: goalTextShown,
    read_plan: [{kind: 'running', service: {name: 'hermes'}}],
    verification: [{command: "systemctl is-active -- 'hermes'.service", observation: {kind: 'running', value: true}}],
    completed: [
      exec('hermes --version', 0, 'hermes 1.4.0'),
      exec('hermes config check', 0, 'ok'),
      exec('claude --version', 0, '2.1.0 (Claude Code)'),
      exec('claude doctor', 1, 'advisory warning'),
      exec('codex --version', 0, 'codex-cli 0.46.0'),
    ],
  };
  send({...base(), sessions: [], tasks: [goodTask]});
  respondHealth(healthyReading);
  guard('machine-detail healthy after verified rollback');
  check(q('#m2-machine-live').textContent === 'Healthy', 'healthy state returns only after verified checks and active service');
  check(!visible(q('#rollback-card')), 'rollback card hides once server is verified healthy');

  // 7. Degraded ready screen never claims Ready / Installed and responding, and surfaces One-tap rollback.
  const degradedReadyTask = {
    ...taskBase,
    id: 'task-3', machine: 'box-a', start_session: 'sess-3', status: 'complete',
    verdict: delivered, goal: goalTextShown,
    read_plan: [{kind: 'running', service: {name: 'hermes'}}],
    verification: [{command: "systemctl is-active -- 'hermes'.service", observation: {kind: 'running', value: true}}],
    completed: [
      exec('hermes --version', 0, 'hermes 1.4.0'),
      exec('hermes config check', 1, 'config check failed'),
    ],
  };
  send({...base(), sessions: [{identity: 'sess-3', session_state: 'active', bound_set: ['box-a'], goal: {text: goalTextShown}}], tasks: [degradedReadyTask]});
  q('#m2-continue').click();
  check(screen() === 'ready', `expected ready screen, got ${screen()}`);
  guard('ready screen with decisive config check failure');
  check(!q('#ready-title').textContent.includes('is ready!'), `ready screen must not claim ready on failed check: ${q('#ready-title').textContent}`);
  check(q('#m4-verdict').dataset.tone === 'warn', 'verdict badge must be warn when decisive check failed');
  check(visible(q('#ready-rollback-card')), 'ready screen surfaces one-tap rollback card on decisive failure');

  return {theme: document.documentElement.dataset.theme ?? 'dark'};
}

async function runBrowserControls(sourcesOverride) {
  let directory, browser;
  try {
    directory = await mkdtemp(join(tmpdir(), 'guided-bundle-'));
    browser = await launchBrowser(directory);
    const sources = sourcesOverride ?? await pageSources();
    const url = await writePage(directory, sources);
    const sizes = {dark: [390, 844], light: [360, 644]};
    for (const theme of ['dark', 'light']) {
      const script = `window.pageIssues = [];
window.postedToWorker = [];
addEventListener('securitypolicyviolation', event => pageIssues.push('CSP: ' + event.violatedDirective));
addEventListener('error', event => pageIssues.push('error: ' + event.message));
addEventListener('unhandledrejection', event => pageIssues.push('rejection: ' + event.reason));
try { ${theme === 'light' ? "localStorage.setItem('farseed-theme', 'light')" : "localStorage.removeItem('farseed-theme')"}; localStorage.removeItem('farseed-servers'); } catch {}
window.workers = [];
globalThis.Worker = class { constructor() { workers.push(this); this.heard = []; } postMessage(message) {
  postedToWorker.push(message);
  if (message.request?.page_aggregate) {
    this.onmessage({data: {page_aggregate: {request: message.request.page_aggregate.request, clean: true}}});
  }
} terminate() {} addEventListener(type, heard) { this.heard.push(heard); } };
Object.defineProperty(navigator, 'storage', {configurable: true, value: {persisted: async () => true, persist: async () => true}});
globalThis.fetch = async () => ({ok: false});
addEventListener('DOMContentLoaded', () => {
${sources.ui}
${sources.boot}
${assertMobileLayout.toString()}
${screenProblems.toString()}
const runScenario = ${browserScenario.toString()};
globalThis.runGuidedFlow = () => runScenario();
});`;
      const [width, height] = sizes[theme];
      const page = await browser.open({url, script, width, height});
      try {
        const result = await page.afterLoad('runGuidedFlow()');
        if (result?.error) throw Error(`${theme}: ${result.error}`);
        if (page.issues.length) throw Error(`${theme}: ${page.issues.join('; ')}`);
        assert.equal(result.theme, theme);
        console.log(`PASS ${theme} guided-bundle-rollback (${width}x${height})`);
      } finally {
        await page.close();
      }
    }
  } finally {
    if (browser) await browser.close();
    if (directory) await rm(directory, {recursive: true, force: true, maxRetries: 5});
  }
}

// ---------------------------------------------------------------------------------------------
// Phase 3: Targeted negative controls (removing each guard MUST make its control fail).
// ---------------------------------------------------------------------------------------------
async function runNegativeControls() {
  const tmpDir = await mkdtemp(join(tmpdir(), 'guided-neg-'));
  try {
    const recipesSrc = await readFile('www/ui/recipes.js', 'utf8');
    const mutations = [
      {
        name: 'default-hermes-guard',
        mutate: src => src.replace("item.role === 'default mobile assistant'", "item.id === 'openclaw'"),
      },
      {
        name: 'advisory-check-guard',
        mutate: src => src.replaceAll('!item.advisory?.includes(check)', 'true'),
      },
      {
        name: 'step-order-guard',
        mutate: src => src.replace('${step1}\\n${step2}\\n${step3}', '${step2}\\n${step1}\\n${step3}'),
      },
      {
        name: 'rollback-visibility-guard',
        mutate: src => src.replace('if (!degraded || (!point && !failedRollback)) return {show: false};', 'return {show: false};'),
      },
    ];
    for (const {name, mutate} of mutations) {
      const broken = mutate(recipesSrc);
      assert.notEqual(broken, recipesSrc, `negative control ${name} mutation must change source`);
      const file = join(tmpDir, `${name}.mjs`);
      await writeFile(file, broken);
      const brokenMod = await import(pathToFileURL(file).href);
      let failed = false;
      try {
        await runRecipeControls(brokenMod);
      } catch {
        failed = true;
      }
      assert.ok(failed, `negative control ${name}: removing guard MUST fail controls`);
      console.log(`PASS negative-control ${name} (rejected as expected)`);
    }

    // Browser-level negative control: allowing skip on mandatory pre-change restore point MUST fail.
    const sources = await pageSources();
    const brokenUi = sources.ui.replace('skip.hidden = !then || Boolean(mandatoryRestore);', 'skip.hidden = !then;');
    assert.notEqual(brokenUi, sources.ui, 'mandatory-restore-skip mutation must change source');
    let browserFailed = false;
    try {
      await runBrowserControls({...sources, ui: brokenUi});
    } catch (error) {
      browserFailed = /skip button is hidden/.test(String(error));
    }
    assert.ok(browserFailed, 'negative control mandatory-restore-skip: removing guard MUST fail browser control');
    console.log('PASS negative-control mandatory-restore-skip (rejected as expected)');

    // Browser-level negative control: reporting incomplete rollback as verified MUST fail.
    const brokenTruthUi = sources.ui.replace(
      "if (failed.length === 0 && verdict === 'verified')",
      "if (verdict === 'verified' || verdict === 'incomplete')",
    );
    assert.notEqual(brokenTruthUi, sources.ui, 'rollback-truthfulness mutation must change source');
    let truthFailed = false;
    try {
      await runBrowserControls({...sources, ui: brokenTruthUi});
    } catch {
      truthFailed = true;
    }
    assert.ok(truthFailed, 'negative control rollback-truthfulness: removing guard MUST fail browser control');
    console.log('PASS negative-control rollback-truthfulness (rejected as expected)');
  } finally {
    await rm(tmpDir, {recursive: true, force: true, maxRetries: 5});
  }
}

const liveRecipes = await import('../www/ui/recipes.js');
await runRecipeControls(liveRecipes);
console.log('PASS recipe guided-bundle, advisory-check & rollback-assessment controls');
await runBrowserControls();
await runNegativeControls();
console.log('check-guided-bundle-rollback: all positive and negative controls passed');
