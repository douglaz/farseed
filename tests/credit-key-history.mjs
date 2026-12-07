import assert from 'node:assert/strict';
import {setTimeout as delay} from 'node:timers/promises';
import {creditProof} from '../scripts/credit-page.mjs';

export async function creditKeyHistoryProof(context) {
  const {credit, workerEvaluate, message} = context;
  const {state} = credit;
  state.mintCap = 1;
  let mintsWithHistory = 0;
  const retired = 'fixture-retired-record';
  const current = 'fixture-current-record';

  await creditProof({
    ...context,
    name: 'credit-key',
    message: async data => {
      if (data.credit_request?.action === 'new_key' && mintsWithHistory++ === 0) {
        const {report, exported} = await workerEvaluate(`(async () => {
          const api = await import(new URL('./pkg/tau_web.js', self.location.href).href);
          return {report: JSON.parse(await api.test_application_key_history()),
            exported: JSON.parse(await api.store_state())};
        })()`);
        const ids = value => value.poc_targets[0].application_inference_keys.map(key => key.record_id);
        assert.deepEqual(ids(report), [current]);
        assert.deepEqual(ids(exported), [retired, current]);
        for (const key of exported.poc_targets[0].application_inference_keys) {
          state.keys.push({_id: key.record_id, name: key.name,
            api_key: 'synthetic-' + key.record_id, deleted_at: null});
        }
      }
      await message(data);
    },
  });

  assert.equal(mintsWithHistory, 7, 'the shared fixture ran each New key case');
  assert.ok(state.deletes.includes('key-1'), 'the former session credential was revoked');

  // End lists keys before deleting the last issued key. Wait for that DELETE
  // before replacing the listing, so End cannot see either of the new rows.
  const lastIssued = 'key-' + state.mintCalls;
  const deadline = AbortSignal.timeout(60_000);
  while (!state.deletes.includes(lastIssued)) {
    await delay(25, undefined, {signal: deadline});
  }

  // A lost response leaves only the mint name in the store. Both new rows
  // match that name, but only the retired application key must be excluded.
  const {name: lostName} = state.keys.find(key => key._id === 'key-' + (state.mintCalls - 1));
  const genuine = 'fixture-leftover-record';
  const listing = (id, name) => ({_id: id, name, deleted_at: null});
  state.keyListPages = new Map([['/keys?include_disabled=true', {
    data: [listing(retired, lostName), listing(genuine, lostName)],
  }]]);
  const line = await workerEvaluate(`(async () => {
    const api = await import(new URL('./pkg/tau_web.js', self.location.href).href);
    return JSON.parse(await api.leftover_read());
  })()`);
  assert.equal(line.count, 1, 'the leftover scan offers only the genuine ended-session key');
  const deletes = state.deletes.length;
  await message({credit_request: {action: 'revoke_leftover', line: line.line}});
  await context.wait("fixtureEvents.some(e=>e.fixture_credit_complete==='revoke_leftover')");
  assert.ok(state.deletes.slice(deletes).includes(genuine), 'Revoke deletes the offered leftover');
  assert.ok(!state.deletes.includes(retired), 'Revoke excludes the retired application issuer ID');
  context.check(true, 'leftover scan excludes the retired application key and revokes the genuine leftover');
}
