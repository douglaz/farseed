#!/usr/bin/env python3
"""Issue or revoke one machine pass, or issue, revoke or remove the deployment's
any-address pass, through one pinned, locked SSH session."""
import argparse
import time

from relay_ops import (Refused, cli_error, connection_arguments, mask, remote_program,
                       run_remote, validate_connection)
from pass_ops import (ANY_DEFAULTS, ANY_LIMITS, ANY_MODES, any_record, validate_expiry,
                      validate_parameters, write_toml)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('issue', 'revoke') + ANY_MODES)
    connection_arguments(parser)
    for name in ('key', 'standing-key', 'expect-binary-sha256'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--address')
    parser.add_argument('--expiry-unix', type=int)
    parser.add_argument('--max-hours', type=int, default=24)
    parser.add_argument('--max-days', type=int, default=30)
    for name, _, _ in ANY_LIMITS:
        parser.add_argument('--' + name.replace('_', '-'), type=int, default=ANY_DEFAULTS[name])
    parser.add_argument('--deny-cidr', action='append', default=[])
    parser.add_argument('--timeout', type=int, default=60)
    parser.add_argument('--old-relay-counts-only', action='store_true',
                        help='machine passes on a relay binary that names no applied file '
                             'digest: match counts only and report COUNTS MATCHED')
    args = parser.parse_args()
    validate_connection(parser, args)
    any_mode = args.mode in ANY_MODES
    if not any_mode and args.address is None:
        raise Refused(args.mode + ' requires address')
    params = {name: getattr(args, name) for name in
              ('mode', 'key', 'address', 'standing_key', 'expect_binary_sha256',
               'expiry_unix', 'max_hours', 'deny_cidr', 'timeout', 'old_relay_counts_only')}
    if any_mode:
        params.update(max_days=args.max_days,
                      **{name: getattr(args, name) for name, _, _ in ANY_LIMITS})
    params['key'] = params['key'].lower()
    params['standing_key'] = params['standing_key'].lower()
    validate_parameters(params)
    if args.mode in ('issue', 'issue-any') and args.expiry_unix is None:
        raise Refused(args.mode + ' requires expiry-unix')
    if args.dry_run:
        validate_expiry(params, int(time.time()))
        # The preview is deliberately non-executable: secrets remain masked.
        preview = dict(params, key=params['key'][:8] + '<redacted>', standing_key='<redacted>')
        if not any_mode:
            preview.update(address=mask(args.address),
                           deny_cidr=['<configured CIDR>' for _ in args.deny_cidr])
        print('DRY RUN: one locked session; no commands executed')
        address = 'any' if any_mode else mask(args.address)
        print(f"PLAN mode={args.mode} key={params['key'][:8]} address={address} "
              f'expiry={args.expiry_unix} max-hours={args.max_hours} timeout={args.timeout}; '
              'N/M and ALREADY/tombstones require the locked remote snapshot')
        match = ('match N/M only (COUNTS MATCHED, never CONFIRMED)' if args.old_relay_counts_only
                 else "match this file's sha256 and N/M")
        print('PLAN: validate running build and firewall; protect standing pass; '
              'resolve ALREADY/tombstones; publish atomically; reload once; ' + match)
        if any_mode:
            # The any-address key is served to every user of the app, so the exact record,
            # key included, is shown.
            record = any_record(params)
            if args.mode == 'issue-any':
                print("RECORD appended, or replacing this key's unrevoked any-address record:")
            elif args.mode == 'revoke-any':
                record['revoked'] = True
                print('RECORD after revocation; the published record must be exactly this, '
                      'with revoked = false or already true:')
            else:
                record['revoked'] = True
                print('RECORD removed; the published record must be exactly this:')
            print(write_toml([record]).decode(), end='')
        print(remote_program('pass_ops', preview), end='')
        return 0
    command = 'sudo -n flock -x /run/lock/tau-relay-passes.lock python3 -'
    return run_remote(args, command, remote_program('pass_ops', params), 'NOT CONFIRMED')


if __name__ == '__main__':
    raise SystemExit(cli_error(main, 'NOT CONFIRMED'))
