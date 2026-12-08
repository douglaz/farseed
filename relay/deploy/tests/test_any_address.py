"""Offline coverage of the any-address pass in the deploy scripts; every reader is fake."""
import base64
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_operations import (DEPLOYED, FakeSystem, KEYS, NEW, NOW, OLD, UNIT, ops, passes,
                             upgrade)

DEFAULT_LIMITS = dict(new_destinations=30, new_destination_window=900, connections=16)
# Relay executables that load any-address records carry the loader's refusal text, and the
# text before the applied file's digest in their reload line.
CAPABLE = b'relay executable: ' + passes.ANY_MARKER + passes.DIGEST_MARKER
NEW_ANY = b'new executable: ' + passes.ANY_MARKER + passes.DIGEST_MARKER


def any_record(key=KEYS[1], expiry=NOW + 30 * 86400, **fields):
    record = dict(key=key, hosts=[], any_host=True, expiry=expiry)
    record.update(DEFAULT_LIMITS)
    record['revoked'] = False
    record.update(fields)
    return record


class AnySystem(FakeSystem):
    """The fake relay host, with the running executable's bytes for the support check."""

    executables = FakeSystem.executables + (CAPABLE, NEW_ANY)

    def install(self, data):
        self.put(ops.BINARY, data, 0o755)
        self.running = ops.sha(data)


class AnyAddressTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(self.temp.cleanup)
        self.system = AnySystem(self.temp.name)
        self.system.install(CAPABLE)
        self.output = []
        self.params = self.any_params('issue-any')

    def any_params(self, mode, expect=CAPABLE, **changes):
        params = dict(mode=mode, key=KEYS[1], address=None, standing_key=KEYS[0],
                      expect_binary_sha256=ops.sha(expect), expiry_unix=NOW + 30 * 86400,
                      max_hours=24, deny_cidr=[], timeout=4, max_days=30, **DEFAULT_LIMITS)
        params.update(changes)
        return params

    def current(self):
        return passes.records(self.system.read(ops.PASSES))

    def put(self, records):
        self.system.put(ops.PASSES, passes.write_toml(records), 0o640)

    def run_op(self, params=None):
        self.output.clear()
        try:
            return passes.perform(self.system, params or self.params, self.output.append)
        except ops.Refused as error:
            self.output.append('NOT CONFIRMED: ' + str(error))
            return 1

    def refused(self, reason, params=None):
        before = self.system.read(ops.PASSES)
        self.system.calls.clear()
        self.assertEqual(self.run_op(params), 1)
        self.assertIn('NOT CONFIRMED: ' + reason, self.output)
        self.assertEqual(self.system.read(ops.PASSES), before)
        self.assertFalse(any(call[0] == 'stage' for call in self.system.calls))
        self.assertNotIn(('systemctl', 'reload', ops.SERVICE), self.system.calls)

    # The pass file format.

    def test_records_accept_any_address_records_and_round_trip_exactly(self):
        for record in (any_record(),
                       dict(key=KEYS[1], hosts=[], any_host=True, expiry=NOW + 10),
                       any_record(new_destinations=1, new_destination_window=900, connections=1),
                       any_record(new_destinations=60, new_destination_window=86400, connections=32),
                       any_record(revoked=True)):
            with self.subTest(record=record):
                data = passes.write_toml(self.system.original_records + [record])
                self.assertEqual(passes.records(data), self.system.original_records + [record])
        self.assertEqual(passes.write_toml([any_record(expiry=NOW + 10)]),
                         ('[[passes]]\nkey = "' + KEYS[1] + '"\nhosts = []\nany_host = true\n'
                          f'expiry = {NOW + 10}\nnew_destinations = 30\n'
                          'new_destination_window = 900\nconnections = 16\nrevoked = false\n\n').encode())

    def test_old_pass_files_keep_their_meaning_and_bytes(self):
        old = [dict(key=KEYS[0], hosts=['standing.example.net'], expiry=NOW + 100_000),
               dict(key=KEYS[2], hosts=['8.8.8.8', 'host.example'], expiry=NOW + 10, revoked=True)]
        text = ('[[passes]]\nkey = "' + KEYS[0] + '"\nhosts = ["standing.example.net"]\n'
                f'expiry = {NOW + 100_000}\n\n[[passes]]\nkey = "' + KEYS[2]
                + f'"\nhosts = ["8.8.8.8", "host.example"]\nexpiry = {NOW + 10}\nrevoked = true\n\n')
        self.assertEqual(passes.write_toml(old), text.encode())
        self.assertEqual(passes.records(text.encode()), old)

    def test_records_refuse_malformed_any_address_and_everything_refused_before(self):
        base = any_record()
        for reason, record in (
                ('invalid any-address pass', dict(base, any_host=False)),
                ('invalid any-address pass', dict(base, any_host='true')),
                ('invalid any-address pass', dict(base, any_host=1)),
                ('invalid any-address pass', dict(base, hosts=['8.8.8.8'])),
                ('invalid any-address pass', dict(base, hosts=['*'])),
                ('invalid any-address pass', dict(base, new_destinations=0)),
                ('invalid any-address pass', dict(base, new_destinations=61)),
                ('invalid any-address pass', dict(base, new_destination_window=899)),
                ('invalid any-address pass', dict(base, new_destination_window=86401)),
                ('invalid any-address pass', dict(base, connections=0)),
                ('invalid any-address pass', dict(base, connections=33)),
                ('invalid any-address pass', dict(base, connections=True)),
                ('invalid any-address pass', dict(base, connections=1.5)),
                ('invalid any-address pass', dict(base, connections='16')),
                ('invalid any-address pass', dict(key=KEYS[1], hosts=['8.8.8.8'], expiry=NOW + 10,
                                                  connections=4)),
                ('invalid pass record', {k: v for k, v in base.items() if k != 'hosts'}),
                ('invalid pass record', {k: v for k, v in base.items() if k != 'expiry'}),
                ('invalid pass record', dict(base, ports=['22'])),
                ('invalid pass values', dict(base, expiry=0)),
                ('invalid pass key', dict(base, key='f' * 64)),
                ('invalid pass hosts', dict(key=KEYS[1], hosts=[], expiry=NOW + 10)),
                ('invalid pass hosts', dict(key=KEYS[1], hosts=['h'] * 17, expiry=NOW + 10)),
                ('duplicate pass key', None)):
            with self.subTest(reason=reason, record=record):
                if record is None:
                    data = ('[[passes]]\nkey = "' + KEYS[1] + '"\nhosts = []\nany_host = true\n'
                            f'expiry = {NOW + 10}\n') * 2
                else:
                    data = self.toml(record)
                with self.assertRaisesRegex(ops.Refused, '^' + reason + '$'):
                    passes.records(data.encode())

    @staticmethod
    def toml(record):
        lines = ['[[passes]]']
        for name, value in record.items():
            if isinstance(value, bool):
                text = str(value).lower()
            elif isinstance(value, str):
                text = '"' + value + '"'
            elif isinstance(value, list):
                text = '[' + ', '.join('"' + item + '"' for item in value) + ']'
            else:
                text = str(value)
            lines.append(f'{name} = {text}')
        return '\n'.join(lines) + '\n'

    # Issue, extend, revoke and remove.

    def test_issue_any_confirmed_with_the_exact_record(self):
        self.assertEqual(self.run_op(), 0)
        self.assertTrue(self.output[-1].startswith('CONFIRMED mode=issue-any'))
        self.assertIn(f'key={KEYS[1][:8]} address=any', self.output[-1])
        self.assertIn('N=2 M=2', self.output[-1])
        self.assertEqual(self.current(), self.system.original_records + [any_record()])
        self.assertEqual(self.system.calls.count(('systemctl', 'reload', ops.SERVICE)), 1)
        self.assertNotIn(KEYS[1], '\n'.join(self.output))

    def test_issue_any_already_extend_and_change_limits(self):
        self.assertEqual(self.run_op(), 0)
        before = self.system.read(ops.PASSES)
        self.system.calls.clear()
        self.assertEqual(self.run_op(), 0)
        self.assertTrue(self.output[-1].startswith('ALREADY mode=issue-any'))
        self.assertEqual(self.system.read(ops.PASSES), before)
        self.assertNotIn(('systemctl', 'reload', ops.SERVICE), self.system.calls)
        # Extension and new limits replace the record in place.
        later = self.any_params('issue-any', expiry_unix=NOW + 31 * 86400, max_days=31,
                                connections=8)
        self.assertEqual(self.run_op(later), 0)
        self.assertIn('N=2 M=2', self.output[-1])
        self.assertEqual(self.current(), self.system.original_records
                         + [any_record(expiry=NOW + 31 * 86400, connections=8)])
        # An expired, unrevoked record is replaced too.
        self.put(self.system.original_records + [any_record(expiry=NOW - 100)])
        self.assertEqual(self.run_op(), 0)
        self.assertEqual(self.current()[-1], any_record())

    def test_issue_any_refusals(self):
        self.put(self.system.original_records
                 + [dict(key=KEYS[2], hosts=['8.8.8.8'], expiry=NOW + 3600),
                    any_record(key=KEYS[3], revoked=True)])
        for reason, changes in (
                ('key already recorded', dict(key=KEYS[2])),
                ('key revoked: issue a new key', dict(key=KEYS[3])),
                ('standing key protected', dict(key=KEYS[0])),
                ('invalid x-only key', dict(key='f' * 64)),
                ('any-address modes take no address or deny CIDR', dict(address='8.8.8.8')),
                ('any-address modes take no address or deny CIDR', dict(deny_cidr=['8.8.0.0/16'])),
                ('expiry must exceed now plus 600 seconds', dict(expiry_unix=NOW + 600)),
                ('expiry exceeds max-days', dict(expiry_unix=NOW + 30 * 86400 + 1)),
                ('expiry exceeds max-days', dict(max_days=1, expiry_unix=NOW + 86401)),
                ('max-days must be greater than 0 and at most 31', dict(max_days=0)),
                ('max-days must be greater than 0 and at most 31', dict(max_days=32)),
                ('new_destinations must be from 1 to 60', dict(new_destinations=0)),
                ('new_destinations must be from 1 to 60', dict(new_destinations=61)),
                ('new_destination_window must be from 900 to 86400',
                 dict(new_destination_window=899)),
                ('connections must be from 1 to 32', dict(connections=33)),
                ('invalid time limits', dict(timeout=0)),
                ('invalid mode', dict(mode='issue-all'))):
            with self.subTest(reason=reason):
                params = self.any_params('issue-any')
                params.update(changes)
                self.refused(reason, params)

    def test_issue_any_refused_inside_confirmation_window_and_when_relay_would_refuse(self):
        self.put(self.system.original_records + [any_record(key=KEYS[2], expiry=NOW + 20)])
        self.refused('expiry inside confirmation window')
        self.put(self.system.original_records + [any_record(key=KEYS[2], expiry=NOW + 32 * 86400)])
        self.refused('any-address expiry beyond lifetime')

    def test_revoke_and_remove_any(self):
        self.assertEqual(self.run_op(), 0)
        self.refused('any-address pass not revoked: revoke it first', self.any_params('remove-any'))
        self.assertEqual(self.run_op(self.any_params('revoke-any')), 0)
        self.assertTrue(self.output[-1].startswith('CONFIRMED mode=revoke-any'))
        self.assertIn('N=2 M=1', self.output[-1])
        self.assertTrue(self.current()[-1]['revoked'])
        # Revoking again re-applies the published revocation and confirms it.
        self.assertEqual(self.run_op(self.any_params('revoke-any')), 0)
        self.assertIn('REAPPLY published revocation: reload without writing', self.output)
        self.assertTrue(self.output[-1].startswith('CONFIRMED mode=revoke-any'))
        # While the revoked record is published, its key is not issued again.
        self.refused('key revoked: issue a new key')
        self.assertEqual(self.run_op(self.any_params('remove-any')), 0)
        self.assertIn('N=1 M=1', self.output[-1])
        self.assertEqual(self.current(), self.system.original_records)
        for mode in ('revoke-any', 'remove-any'):
            with self.subTest(mode=mode):
                self.refused('exact pass record absent', self.any_params(mode))
        # Removal ends that guard, as README and the amendment say: re-issue is the operator's call.
        self.assertEqual(self.run_op(), 0)
        self.assertTrue(self.output[-1].startswith('CONFIRMED mode=issue-any'))

    def test_revoke_and_remove_need_the_exact_record(self):
        self.assertEqual(self.run_op(), 0)
        for mode in ('revoke-any', 'remove-any'):
            for changes in (dict(expiry_unix=NOW + 30 * 86400 + 1), dict(connections=15),
                            dict(new_destinations=29), dict(new_destination_window=901)):
                with self.subTest(mode=mode, changes=changes):
                    self.refused('exact pass record absent', self.any_params(mode, **changes))
        # Only the exact text issue-any writes matches, so the dry run can show it: a
        # hand-written record that omits its limits is not matched.
        self.put(self.system.original_records
                 + [dict(key=KEYS[1], hosts=[], any_host=True, expiry=NOW + 30 * 86400)])
        for mode in ('revoke-any', 'remove-any'):
            with self.subTest(mode=mode, record='hand-written'):
                self.refused('exact pass record absent', self.any_params(mode))

    def test_interrupted_revocation_is_reapplied_not_reported_already(self):
        self.assertEqual(self.run_op(), 0)
        # A revocation published by a run that stopped before its reload.
        self.put(self.system.original_records + [any_record(revoked=True)])
        published = self.system.read(ops.PASSES)
        self.system.calls.clear()
        self.assertEqual(self.run_op(self.any_params('revoke-any')), 0)
        self.assertIn('REAPPLY published revocation: reload without writing', self.output)
        self.assertTrue(self.output[-1].startswith('CONFIRMED mode=revoke-any'))
        self.assertIn('N=2 M=1', self.output[-1])
        self.assertEqual(self.system.read(ops.PASSES), published)
        self.assertFalse(any(call[0] == 'stage' for call in self.system.calls))
        self.assertEqual(self.system.calls.count(('systemctl', 'reload', ops.SERVICE)), 1)
        # A refused or silent reload is not confirmed.
        for lines, reason in ((['pass reload refused'], 'relay refused reload'),
                              ([], 'reload confirmation timeout')):
            with self.subTest(reason=reason):
                self.system.reload_lines = lines
                self.assertEqual(self.run_op(self.any_params('revoke-any')), 1)
                self.assertEqual(self.output[-1], 'NOT CONFIRMED: ' + reason)
                self.assertEqual(self.system.read(ops.PASSES), published)

    def test_issue_any_refused_on_a_relay_without_any_address_support(self):
        # A binary from before the any-address pass would refuse the whole file at its next
        # start, so nothing is published and nothing reloads.
        self.system.install(OLD)
        self.refused('running relay does not load any-address records',
                     self.any_params('issue-any', expect=OLD))
        self.assertEqual(self.current(), self.system.original_records)
        # A capable binary still running over an old installed one (an interrupted rollback)
        # would refuse the file at its next start.
        self.system.running = ops.sha(CAPABLE)
        self.refused('installed relay does not load any-address records')
        self.assertEqual(self.current(), self.system.original_records)
        # The marker is the relay's own refusal text for a malformed any-address record.
        source = (Path(__file__).resolve().parents[2] / 'src/lib.rs').read_text()
        self.assertIn('pub const ANY_HOST_REFUSED: &str = "'
                      + passes.ANY_MARKER.decode() + '";', source)

    def test_remove_any_after_expiry_and_any_modes_ignore_host_records(self):
        self.put(self.system.original_records + [any_record(expiry=NOW - 100)])
        expired = dict(expiry_unix=NOW - 100)
        self.refused('any-address pass not revoked: revoke it first',
                     self.any_params('remove-any', **expired))
        self.assertEqual(self.run_op(self.any_params('revoke-any', **expired)), 0)
        self.assertEqual(self.run_op(self.any_params('remove-any', **expired)), 0)
        self.assertEqual(self.current(), self.system.original_records)
        self.put(self.system.original_records + [dict(key=KEYS[1], hosts=['8.8.8.8'],
                                                      expiry=NOW + 3600)])
        for mode in ('revoke-any', 'remove-any'):
            with self.subTest(mode=mode):
                self.refused('key already recorded', self.any_params(mode))

    def test_machine_pass_operations_keep_the_any_address_record(self):
        self.assertEqual(self.run_op(), 0)
        host = dict(mode='issue', key=KEYS[2], address='8.8.8.8', standing_key=KEYS[0],
                    expect_binary_sha256=ops.sha(CAPABLE), expiry_unix=NOW + 3600, max_hours=24,
                    deny_cidr=[], timeout=4)
        self.assertEqual(self.run_op(host), 0)
        self.assertIn('N=3 M=3', self.output[-1])
        self.assertEqual(self.current()[1], any_record())
        self.assertEqual(self.run_op(dict(host, mode='revoke', expiry_unix=None)), 0)
        self.assertEqual(self.current()[1], any_record())
        # A machine pass for the any-address key is refused, as for any recorded key.
        self.refused('key already recorded', dict(host, key=KEYS[1], address='1.1.1.1'))

    # Upgrade and rollback, files only.

    def upgrade_params(self, old=OLD, **changes):
        # The upgrade tests start from the current (old) executable.
        self.system.install(old)
        params = dict(standing_key=KEYS[0], rollback=False,
                      expect_old_binary_sha256=ops.sha(old), expect_old_unit_sha256=ops.sha(UNIT),
                      binary=base64.b64encode(NEW_ANY).decode(),
                      unit=base64.b64encode(UNIT + b'# new\n').decode(),
                      new_binary_sha256=ops.sha(NEW_ANY))
        params.update(changes)
        return params

    def test_upgrade_then_any_address_then_rollback(self):
        original = self.system.read(ops.PASSES)
        upgrade_params = self.upgrade_params()
        # 0. The old binary cannot take the record: issue-any refuses before any change.
        self.refused('running relay does not load any-address records',
                     self.any_params('issue-any', expect=OLD))
        # 1. Upgrade the current binary on the current pass file.
        self.assertEqual(upgrade.perform(self.system, upgrade_params, self.output.append), 0)
        self.assertEqual(self.output[-1], 'PASS UPGRADED')
        self.assertEqual(self.system.read(ops.PASSES), original)
        # 2. Issue the any-address pass on the new binary.
        self.assertEqual(self.run_op(self.any_params('issue-any', expect=NEW_ANY)), 0)
        self.assertTrue(self.output[-1].startswith('CONFIRMED'))
        # 3. A rollback now would restart a binary that refuses the record: refused unchanged.
        rollback = dict(upgrade_params, rollback=True)
        restarts = self.system.restarts
        with self.assertRaisesRegex(ops.Refused, 'any-address record the previous binary cannot load'):
            upgrade.perform(self.system, rollback, self.output.append)
        self.assertEqual(self.system.read(ops.BINARY), NEW_ANY)
        self.assertEqual(self.system.restarts, restarts)
        # 4. Revoke and remove the record, then roll back to the original binary and file.
        self.assertEqual(self.run_op(self.any_params('revoke-any', expect=NEW_ANY)), 0)
        self.assertEqual(self.run_op(self.any_params('remove-any', expect=NEW_ANY)), 0)
        # The original records; each publication's own comment line makes the bytes new.
        self.assertEqual(self.current(), passes.records(original))
        self.output.clear()
        self.assertEqual(upgrade.perform(self.system, rollback, self.output.append), 0)
        self.assertEqual(self.output[-1], 'ROLLED BACK')
        self.assertEqual(self.system.read(ops.BINARY), OLD)
        self.assertEqual(self.system.read(ops.UNIT), UNIT)
        self.assertEqual(self.system.running_sha(), ops.sha(OLD))
        self.assertEqual(self.current(), passes.records(original))

    def test_upgrade_from_a_relay_binary_without_the_digest(self):
        host = dict(mode='issue', key=KEYS[2], address='8.8.8.8', standing_key=KEYS[0],
                    expect_binary_sha256=ops.sha(DEPLOYED), expiry_unix=NOW + 3600, max_hours=24,
                    deny_cidr=[], timeout=4)
        params = self.upgrade_params(old=DEPLOYED)
        # 0. While the deployed binary runs, a machine pass needs the named counts-only mode,
        # which never reports CONFIRMED, and the any-address pass is refused.
        self.refused('running relay does not report the applied file digest', host)
        self.assertEqual(self.run_op(dict(host, old_relay_counts_only=True)), 0)
        self.assertTrue(self.output[-1].startswith('COUNTS MATCHED mode=issue'))
        self.refused('running relay does not load any-address records',
                     self.any_params('issue-any', expect=DEPLOYED))
        # 1. The upgrade restarts the relay and is confirmed by its listening line, not a reload.
        self.output.clear()
        self.assertEqual(upgrade.perform(self.system, params, self.output.append), 0)
        self.assertEqual(self.output[-1], 'PASS UPGRADED')
        # 2. On the new binary the counts-only mode is refused, and every operation is
        # confirmed by the digest of the file it published.
        revoke = dict(host, mode='revoke', expiry_unix=None, expect_binary_sha256=ops.sha(NEW_ANY))
        self.refused('running relay reports the applied file digest: counts-only refused',
                     dict(revoke, old_relay_counts_only=True))
        self.assertEqual(self.run_op(revoke), 0)
        self.assertTrue(self.output[-1].startswith('CONFIRMED mode=revoke'))
        self.assertEqual(self.run_op(self.any_params('issue-any', expect=NEW_ANY)), 0)
        self.assertTrue(self.output[-1].startswith('CONFIRMED mode=issue-any'))
        # The marker is the text the relay prints before the digest.
        source = (Path(__file__).resolve().parents[2] / 'src/lib.rs').read_text()
        self.assertIn('pub const RELOAD_APPLIED_SHA256: &str = "'
                      + passes.DIGEST_MARKER.decode() + '";', source)

    def test_queued_extension_with_equal_counts_never_confirms_a_later_one(self):
        self.assertEqual(self.run_op(), 0)
        # An extension whose reload stays queued: that run ends NOT CONFIRMED.
        self.system.reload_lines = []
        self.assertEqual(self.run_op(self.any_params('issue-any', expiry_unix=NOW + 20 * 86400)), 1)
        self.assertEqual(self.output[-1], 'NOT CONFIRMED: reload confirmation timeout')
        queued = ops.sha(self.system.read(ops.PASSES))
        stale = 'pass reload applied: 2 passes, 2 in force, sha256 ' + queued
        skipped = 'SKIPPED reload of another pass file sha256=' + queued
        # A later extension, with the same counts: the queued snapshot applies first.
        self.system.reload_lines = [stale]
        self.assertEqual(self.run_op(self.any_params('issue-any', expiry_unix=NOW + 25 * 86400)), 1)
        self.assertIn(skipped, self.output)
        self.assertEqual(self.output[-1], 'NOT CONFIRMED: reload confirmation timeout')
        # Once its own snapshot follows, the run confirms on that one.
        self.system.reload_lines = [stale, 'pass reload applied: 2 passes, 2 in force, sha256 {sha256}']
        self.assertEqual(self.run_op(self.any_params('issue-any', expiry_unix=NOW + 30 * 86400)), 0)
        self.assertIn(skipped, self.output)
        self.assertTrue(self.output[-1].startswith('CONFIRMED mode=issue-any'))
        self.assertIn('N=2 M=2', self.output[-1])
        self.assertEqual(self.current()[-1], any_record(expiry=NOW + 30 * 86400))

    def test_republished_records_never_confirm_from_an_earlier_queued_snapshot(self):
        self.assertEqual(self.run_op(), 0)
        # Two extensions whose reloads stay queued: each run ends NOT CONFIRMED.
        self.system.reload_lines = []
        digests = []
        for days in (20, 25):
            self.assertEqual(self.run_op(self.any_params('issue-any', expiry_unix=NOW + days * 86400)), 1)
            digests.append(ops.sha(self.system.read(ops.PASSES)))
        stale = ['pass reload applied: 2 passes, 2 in force, sha256 ' + digest for digest in digests]
        # Republishing an earlier state, record for record: the queued snapshot of that state
        # applies first but carries another digest, so it never confirms this run.
        for days, lines, code in ((20, stale, 1),
                                  (25, stale + ['pass reload applied: 2 passes, 2 in force, sha256 {sha256}'], 0)):
            with self.subTest(days=days):
                self.system.reload_lines = lines
                self.assertEqual(self.run_op(self.any_params('issue-any', expiry_unix=NOW + days * 86400)), code)
                self.assertEqual(self.current()[-1], any_record(expiry=NOW + days * 86400))
                self.assertNotIn(ops.sha(self.system.read(ops.PASSES)), digests)
                self.assertEqual([line for line in self.output if line.startswith('SKIPPED')],
                                 ['SKIPPED reload of another pass file sha256=' + digest for digest in digests])
                if code:
                    self.assertEqual(self.output[-1], 'NOT CONFIRMED: reload confirmation timeout')
                else:
                    self.assertTrue(self.output[-1].startswith('CONFIRMED mode=issue-any'))

    def test_revoked_record_near_expiry_is_still_reapplied(self):
        # A revocation published without its reload, with the record about to expire anyway.
        expiry = NOW + 20
        self.put(self.system.original_records + [any_record(expiry=expiry, revoked=True)])
        self.assertEqual(self.run_op(self.any_params('revoke-any', expiry_unix=expiry)), 0)
        self.assertIn('REAPPLY published revocation: reload without writing', self.output)
        self.assertTrue(self.output[-1].startswith('CONFIRMED mode=revoke-any'))

    def test_upgrade_with_any_address_record_needs_a_reader_previous_binary(self):
        self.put(self.system.original_records + [any_record()])
        protected = {path: self.system.read(path) for path in upgrade.PROTECTED}
        params = self.upgrade_params()
        with self.assertRaisesRegex(ops.Refused, 'any-address record the previous binary cannot load'):
            upgrade.perform(self.system, params, self.output.append)
        self.assertFalse(any(call[0] == 'stage' for call in self.system.calls))
        self.assertEqual(self.system.read(ops.BINARY), OLD)
        params['old_binary_reads_any_address'] = True
        self.assertEqual(upgrade.perform(self.system, params, self.output.append), 0)
        self.assertEqual({path: self.system.read(path) for path in upgrade.PROTECTED}, protected)
        params['rollback'] = True
        self.assertEqual(upgrade.perform(self.system, params, self.output.append), 0)
        self.assertEqual(self.output[-1], 'ROLLED BACK')
        self.assertEqual(self.system.read(ops.BINARY), OLD)

    def test_automatic_rollback_restores_the_previous_binary_with_an_old_file(self):
        self.system.fail_new_start = True
        self.assertEqual(upgrade.perform(self.system, self.upgrade_params(), self.output.append), 1)
        self.assertEqual(self.output[-1], 'ROLLED BACK')
        self.assertEqual(self.system.read(ops.BINARY), OLD)

    # The command line.

    def cli(self, *extra, mode='issue-any'):
        cli = load_cli('issue-pass.py')
        argv = ['issue-pass.py', mode, '--host', 'relay.example.net',
                '--known-hosts', '/operator/known_hosts', '--identity', '/operator/key',
                '--key', KEYS[1], '--standing-key', KEYS[0],
                '--expect-binary-sha256', ops.sha(OLD), *extra]
        output = io.StringIO()
        with patch.object(sys, 'argv', argv), patch.object(ops.subprocess, 'run') as run, \
                patch('time.time', return_value=NOW), contextlib.redirect_stdout(output):
            run.return_value.returncode = 0
            run.return_value.stdout = b''
            code = cli.main()
        return code, output.getvalue(), run

    def test_cli_dry_run_shows_the_exact_record_and_runs_nothing(self):
        code, text, run = self.cli('--expiry-unix', str(NOW + 86400), '--connections', '8',
                                   '--dry-run')
        self.assertEqual(code, 0)
        run.assert_not_called()
        record = passes.write_toml([any_record(expiry=NOW + 86400, connections=8)]).decode()
        self.assertIn(record, text)
        self.assertIn('address=any', text)
        self.assertNotIn(KEYS[0], text)
        revoked = any_record(expiry=NOW + 86400, connections=8, revoked=True)
        for mode, heading, record in (('revoke-any', 'RECORD after revocation', revoked),
                                      ('remove-any', 'RECORD removed', revoked)):
            with self.subTest(mode=mode):
                code, text, run = self.cli('--expiry-unix', str(NOW + 86400), '--connections',
                                           '8', '--dry-run', mode=mode)
                self.assertEqual(code, 0)
                run.assert_not_called()
                self.assertIn(heading, text)
                self.assertIn(passes.write_toml([record]).decode(), text)
                self.assertNotIn(KEYS[0], text)

    def test_cli_sends_one_locked_session_with_the_any_address_parameters(self):
        code, _, run = self.cli('--expiry-unix', str(NOW + 86400))
        self.assertEqual(code, 0)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0][-1],
                         'sudo -n flock -x /run/lock/tau-relay-passes.lock python3 -')
        program = run.call_args.kwargs['input'].decode()
        compile(program, '<remote>', 'exec')
        self.assertIn('issue-any', program)
        self.assertIn('new_destination_window', program)

    def test_cli_refusals_before_transport(self):
        for extra, mode, reason in (
                (('--address', '8.8.8.8', '--expiry-unix', str(NOW + 86400)), 'issue-any',
                 'any-address modes take no address or deny CIDR'),
                ((), 'issue-any', 'issue-any requires expiry-unix'),
                ((), 'revoke-any', 'revoke-any requires expiry-unix'),
                ((), 'remove-any', 'remove-any requires expiry-unix'),
                (('--expiry-unix', str(NOW + 86400), '--connections', '0'), 'revoke-any',
                 'connections must be from 1 to 32'),
                (('--expiry-unix', str(NOW + 86400), '--max-days', '32'), 'issue-any',
                 'max-days must be greater than 0 and at most 31'),
                (('--expiry-unix', str(NOW + 86400), '--new-destinations', '61'), 'issue-any',
                 'new_destinations must be from 1 to 60'),
                (('--expiry-unix', str(NOW + 3600)), 'issue', 'issue requires address'),
                ((), 'revoke', 'revoke requires address')):
            with self.subTest(mode=mode, reason=reason):
                with self.assertRaisesRegex(ops.Refused, '^' + reason + '$'):
                    self.cli(*extra, mode=mode)

    def test_upgrade_cli_passes_the_reader_statement(self):
        cli = load_cli('upgrade.py')
        for flag, expected in (((), False), (('--old-binary-reads-any-address',), True)):
            argv = ['upgrade.py', '--host', 'relay.example.net', '--known-hosts',
                    '/operator/known_hosts', '--identity', '/operator/key', '--standing-key',
                    KEYS[0], '--rollback', '--expect-old-binary-sha256', ops.sha(OLD),
                    '--expect-old-unit-sha256', ops.sha(UNIT), '--dry-run', *flag]
            output = io.StringIO()
            with self.subTest(flag=flag), patch.object(sys, 'argv', argv), \
                    patch.object(ops.subprocess, 'run') as run, contextlib.redirect_stdout(output):
                self.assertEqual(cli.main(), 0)
                run.assert_not_called()
                self.assertIn('"old_binary_reads_any_address": ' + str(expected).lower(),
                              output.getvalue())

    def test_remote_programs_compile_for_every_any_address_mode(self):
        for mode in passes.ANY_MODES:
            source = ops.remote_program('pass_ops', self.any_params(mode))
            compile(source, '<remote>', 'exec')


def load_cli(filename):
    import importlib.util
    deploy = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location('operation_cli', deploy / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


if __name__ == '__main__':
    unittest.main()
