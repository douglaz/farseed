import assert from 'node:assert/strict';
import {test} from 'node:test';
import {runInNewContext} from 'node:vm';
import {verifyCreditRestartHistory} from '../scripts/credit-page.mjs';

async function replayRestart(change = () => {}) {
  const retained = {
    id: 'first', machine: 'fixture', start_session: 'old', status: 'complete',
    goal: 'check this machine', revision: 4, pause_reason: null, verdict: null,
  };
  const original = {
    ...retained, requests: 2, steps: 2, completed: [], pending: null,
    checks: ['ss -H -n -l -t -u'], verification: [],
  };
  const running = {id: 'second', machine: 'fixture', start_session: 'new', status: 'running'};
  const state = {
    full: {...original, session_ended: true},
    summary: {...retained, summary: true},
    task: {...original},
    session: {identity: 'old', session_state: 'ended', bound_set: ['fixture']},
  };
  change(state);

  const fixtureReports = [
    {tasks: [original]},
    {tasks: [state.full, running]},
    {tasks: [state.summary, {...running, status: 'complete', checks: original.checks}]},
  ];
  const fixtureEvents = [
    {fixture_start_run: {session: 'old'}},
    {fixture_start_run: {session: 'new'}},
    {fixture_start_order: ['old', 'new']},
  ];
  const document = {querySelector: () => null};
  const evaluate = async expression => structuredClone(runInNewContext(expression, {fixtureReports, fixtureEvents, document}));
  const wait = async expression => {
    const value = await evaluate(expression);
    assert.ok(value, `fixture wait: ${expression}`);
    return value;
  };
  const requests = [];
  const message = async ({task_details: {request, ...selection}}) => {
    requests.push(selection);
    const reply = 'id' in selection ? {task: state.task} : {sessions: [state.session]};
    fixtureEvents.push({task_details: {...selection, request, ...reply}});
  };
  const control = async selection => {
    assert.deepEqual(selection, {inspect: true});
    return {inference_requests: 9};
  };

  await verifyCreditRestartHistory({evaluate, wait, message, control}, original, 'old', 8);
  assert.deepEqual(requests, [{id: 'first'}, {machine: 'fixture', page: 0}]);
}

test('the restart fixture checks the full row, summary and protected history', async () => {
  await replayRestart();
  await assert.rejects(replayRestart(state => { delete state.full.session_ended; }), /historical completed task/);
  await assert.rejects(replayRestart(state => { delete state.summary.summary; }), /retained as a summary/);
  await assert.rejects(replayRestart(state => { state.task.requests++; }), /detail keeps requests/);
  await assert.rejects(replayRestart(state => { state.session.session_state = 'running'; }), /original session is ended/);
});
