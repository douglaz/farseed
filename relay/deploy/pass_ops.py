"""Locked pass-file planning, publication and reload confirmation."""
import copy
import ipaddress
import json
import re
import tomllib
import uuid

from relay_ops import (BINARY, CONFIG, PASSES, UNIT, SERVICE, Refused, System, check_rule,
                       hash_argument, mask, require, sha, valid_key)

# Copied exactly from relay/src/policy.rs:63-82 (V4_DENY).
V4_DENY = (
    (0x00000000, 8),
    (0x0a000000, 8),
    (0x64400000, 10),
    (0x7f000000, 8),
    (0xa9fe0000, 16),
    (0xac100000, 12),
    (0xc0000000, 24),
    (0xc0000200, 24),
    (0xc01fc400, 24),
    (0xc034c100, 24),
    (0xc0586300, 24),
    (0xc0a80000, 16),
    (0xc0af3000, 24),
    (0xc6120000, 15),
    (0xc6336400, 24),
    (0xcb007100, 24),
    (0xe0000000, 4),
    (0xf0000000, 4),
)


# The relay's AnyHostLimits (relay/src/lib.rs): each settable limit with its range, and the
# longest any-address lifetime in seconds, counted from the relay's load.
ANY_LIMITS = (('new_destinations', 1, 60), ('new_destination_window', 900, 86_400),
              ('connections', 1, 32))
ANY_LIFETIME = 31 * 24 * 3600
FIELDS = {'key', 'hosts', 'expiry', 'revoked', 'any_host'} | {name for name, _, _ in ANY_LIMITS}
HOST_MODES = ('issue', 'revoke')
ANY_MODES = ('issue-any', 'revoke-any', 'remove-any')
# relay/src/lib.rs ANY_HOST_REFUSED: present only in a relay binary that loads any-address records.
ANY_MARKER = b'invalid any-address pass'
ANY_DEFAULTS = {'new_destinations': 30, 'new_destination_window': 900, 'connections': 16}
# relay/src/lib.rs RELOAD_APPLIED_SHA256: present only in a relay binary whose reload success
# line names the SHA-256 of the pass file it applied.
DIGEST_MARKER = b' in force, sha256 '
APPLIED = re.compile(r'pass reload applied: (\d+) passes, (\d+) in force, sha256 ([0-9a-f]{64})')
COUNTS_ONLY = 'old_relay_counts_only'


def records(data):
    file = tomllib.loads(data.decode())
    require(set(file) == {'passes'} and isinstance(file['passes'], list), 'invalid pass file')
    passes = file['passes']
    require(len(passes) <= 128, 'too many passes')
    keys, hosts = set(), set()
    for record in passes:
        require(isinstance(record, dict) and set(record) <= FIELDS
                and {'key', 'hosts', 'expiry'} <= set(record), 'invalid pass record')
        require(valid_key(record['key']), 'invalid pass key')
        require(type(record['expiry']) is int and 0 < record['expiry'] <= 2**64 - 1
                and type(record.get('revoked', False)) is bool, 'invalid pass values')
        if 'any_host' in record:
            # Stated in so many words: any_host = true with hosts = [], limits in range.
            require(record['any_host'] is True and record['hosts'] == []
                    and all(type(record.get(name, low)) is int and low <= record.get(name, low) <= high
                            for name, low, high in ANY_LIMITS), 'invalid any-address pass')
        else:
            require(not any(name in record for name, _, _ in ANY_LIMITS), 'invalid any-address pass')
            require(isinstance(record['hosts'], list) and 1 <= len(record['hosts']) <= 16
                    and all(isinstance(host, str) and host for host in record['hosts']),
                    'invalid pass hosts')
        require(record['key'] not in keys, 'duplicate pass key')
        keys.add(record['key'])
        for host in record['hosts']:
            require(host not in hosts, 'duplicate pass host')
            hosts.add(host)
    return passes


def standing_digest(passes, key, now):
    standing = [record for record in passes if record['key'] == key]
    require(len(standing) == 1, 'standing pass absent')
    require(live(standing[0], now), 'standing pass not in force')
    return sha(json.dumps(standing[0], sort_keys=True, separators=(',', ':')).encode())


def live(record, now):
    return not record.get('revoked', False) and now < record['expiry']


def write_toml(passes):
    if not passes:
        return b'passes = []\n'
    lines = []
    for record in passes:
        lines += ['[[passes]]', 'key = ' + json.dumps(record['key']),
                  'hosts = ' + json.dumps(record['hosts'])]
        if 'any_host' in record:
            lines.append('any_host = ' + str(record['any_host']).lower())
        lines.append('expiry = ' + str(record['expiry']))
        for name, _, _ in ANY_LIMITS:
            if name in record:
                lines.append(f'{name} = {record[name]}')
        if 'revoked' in record:
            lines.append('revoked = ' + str(record['revoked']).lower())
        lines.append('')
    data = ('\n'.join(lines) + '\n').encode()
    require(len(data) <= 256 * 1024, 'pass file too large')
    require(records(data) == passes, 'TOML round-trip mismatch')
    return data


def publication(passes):
    """The bytes to publish: the fixed TOML and a comment unique to this publication, so no
    earlier snapshot, queued or applied, carries the digest of this one, even with equal records."""
    data = write_toml(passes) + b'# publication ' + uuid.uuid4().hex.encode() + b'\n'
    require(len(data) <= 256 * 1024, 'pass file too large')
    return data


def validate_parameters(params):
    require(params['mode'] in HOST_MODES + ANY_MODES, 'invalid mode')
    require(valid_key(params['key']) and valid_key(params['standing_key']), 'invalid x-only key')
    require(params['key'] != params['standing_key'], 'standing key protected')
    require(type(params.get(COUNTS_ONLY, False)) is bool, 'invalid counts-only flag')
    if params['mode'] in ANY_MODES:
        # Any-address records need a relay built with the digest, so counts never confirm them.
        require(not params.get(COUNTS_ONLY, False),
                'counts-only confirmation is for machine passes only')
        return validate_any(params)
    try:
        address = ipaddress.IPv4Address(params['address'])
    except ipaddress.AddressValueError:
        raise Refused('address must be literal IPv4') from None
    require(address.is_global, 'address must be public IPv4')
    if params['mode'] == 'issue':
        require(not any(int(address) >> (32 - bits) == base >> (32 - bits)
                        for base, bits in V4_DENY), 'address denied by relay policy')
    require(params['timeout'] > 0, 'invalid time limits')
    require(0 < params['max_hours'] <= 24, 'max-hours must be greater than 0 and at most 24')
    hash_argument(params['expect_binary_sha256'])
    for cidr in params['deny_cidr']:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            raise Refused('invalid deny CIDR') from None
        require(address not in network, 'address denied by CIDR')
    return str(address)


def validate_any(params):
    require(params.get('address') is None and not params.get('deny_cidr'),
            'any-address modes take no address or deny CIDR')
    require(params['timeout'] > 0, 'invalid time limits')
    hash_argument(params['expect_binary_sha256'])
    if params['mode'] == 'issue-any':
        require(type(params['max_days']) is int and 0 < params['max_days'] <= ANY_LIFETIME // 86400,
                'max-days must be greater than 0 and at most 31')
    # Every mode names the exact record: revoke-any and remove-any match it before changing it.
    require(type(params['expiry_unix']) is int and params['expiry_unix'] > 0,
            params['mode'] + ' requires expiry-unix')
    for name, low, high in ANY_LIMITS:
        require(type(params[name]) is int and low <= params[name] <= high,
                f'{name} must be from {low} to {high}')
    return None


def any_record(params):
    """The exact record issue-any publishes, and the one revoke-any and remove-any match."""
    record = dict(key=params['key'], hosts=[], any_host=True, expiry=params['expiry_unix'])
    record.update((name, params[name]) for name, _, _ in ANY_LIMITS)
    record['revoked'] = False
    return record


def check_any_support(system):
    # A binary from before the any-address pass refuses the whole file: the running one at
    # this reload, the installed one at the next start.
    require(ANY_MARKER in system.running_binary(), 'running relay does not load any-address records')
    require(ANY_MARKER in system.read(BINARY), 'installed relay does not load any-address records')


def check_digest_support(system, counts_only):
    # Counts alone cannot tell this run's snapshot from an earlier queued one with equal
    # counts, so a relay that names the applied file's digest is confirmed by it. Counts-only
    # confirmation is refused unless the operator names it, and only on a relay without it.
    reports = DIGEST_MARKER in system.running_binary()
    if counts_only:
        require(not reports, 'running relay reports the applied file digest: counts-only refused')
    else:
        require(reports, 'running relay does not report the applied file digest')


def reload_outcome(lines, expected, digest, counts_only):
    """Read the journal lines after the cursor in order. Return whether the latest pass file
    they show applied is this run's, and the digests of other pass files applied."""
    others, latest = [], None
    for line in lines:
        # A refusal names no file, so it ends the run wherever it appears.
        if line == 'pass reload refused':
            raise Refused('relay refused reload')
        if not line.startswith('pass reload applied:'):
            continue
        if counts_only:
            require(line == expected, 'reload counts mismatch')
            return True, others
        match = APPLIED.fullmatch(line)
        require(match, 'reload line without file digest')
        latest = match[3]
        if latest != digest:
            # An earlier queued snapshot, or a file this run did not publish: not this outcome.
            others.append(latest)
            continue
        require(line == f'{expected}, sha256 {digest}', 'reload counts mismatch')
    # A snapshot shown applying after one with this digest replaced it: keep waiting for this
    # file to apply again.
    return latest == digest, others


def validate_expiry(params, now):
    if params['mode'] in ('issue', 'issue-any'):
        expiry = params['expiry_unix']
        require(type(expiry) is int and expiry > now + 600, 'expiry must exceed now plus 600 seconds')
    if params['mode'] == 'issue':
        require(expiry <= now + params['max_hours'] * 3600, 'expiry exceeds max-hours')
    if params['mode'] == 'issue-any':
        require(expiry <= now + params['max_days'] * 86400, 'expiry exceeds max-days')


def plan_any(params, passes, now):
    result = copy.deepcopy(passes)
    found = [record for record in result if record['key'] == params['key']]
    current = found[0] if found else None
    require(current is None or 'any_host' in current, 'key already recorded')
    if params['mode'] == 'issue-any':
        record = any_record(params)
        if current is None:
            result.append(record)
            return result, [], False, record['expiry']
        # Refused while the revoked record is published; remove-any ends this guard.
        require(not current.get('revoked', False), 'key revoked: issue a new key')
        if current == record and live(current, now):
            return result, [], True, record['expiry']
        result[result.index(current)] = record
        return result, [], False, record['expiry']
    # The named record exactly as issue-any wrote it, so a dry run shows the exact text.
    revoked = dict(any_record(params), revoked=True)
    require(current in (any_record(params), revoked), 'exact pass record absent')
    if params['mode'] == 'revoke-any':
        if current == revoked:
            return result, [], True, current['expiry']
        current['revoked'] = True
        return result, [], False, current['expiry']
    require(current == revoked, 'any-address pass not revoked: revoke it first')
    result.remove(current)
    return result, [], False, current['expiry']


def plan(params, passes, own_public, now):
    address = validate_parameters(params)
    if params['mode'] in ANY_MODES:
        validate_expiry(params, now)
        return plan_any(params, passes, now)
    require(address not in [str(ipaddress.ip_address(ip)) for ip in own_public],
            'address belongs to relay')
    validate_expiry(params, now)
    result = copy.deepcopy(passes)
    matches = [record for record in result if record['key'] == params['key']
               and record['hosts'] == [address]]
    if params['mode'] == 'revoke':
        require(len(matches) == 1, 'exact pass record absent')
        if matches[0].get('revoked', False):
            return result, [], True, matches[0]['expiry']
        matches[0]['revoked'] = True
        return result, [], False, matches[0]['expiry']
    if matches and live(matches[0], now):
        return result, [], True, matches[0]['expiry']
    require(not any(record['key'] == params['key'] and record not in matches for record in result),
            'key already recorded')
    tombstones = [record for record in result if address in record['hosts']]
    require(not any(live(record, now) for record in tombstones), 'address already live')
    require(not any(record['key'] == params['standing_key'] for record in tombstones),
            'standing pass protected')
    result = [record for record in result if record not in tombstones]
    result.append(dict(key=params['key'], hosts=[address], expiry=params['expiry_unix'], revoked=False))
    return result, tombstones, False, params['expiry_unix']


def check_running(system, expected):
    require(system.active(), 'unit not active')
    require(system.running_sha() == expected, 'running binary sha mismatch')


def perform(system, params, emit=print):
    validate_parameters(params)
    check_running(system, params['expect_binary_sha256'])
    unit = system.read(UNIT).decode()
    require(re.search(r'^ExecReload=/bin/kill -HUP \$MAINPID\s*$', unit, re.M),
            'ExecReload missing')
    check_rule(system)
    if params['mode'] == 'issue-any':
        check_any_support(system)
    counts_only = params.get(COUNTS_ONLY, False)
    check_digest_support(system, counts_only)
    before_data = system.read(PASSES)
    before = records(before_data)
    now = system.now()
    standing_before = standing_digest(before, params['standing_key'], now)
    config = tomllib.loads(system.read(CONFIG).decode())
    require(config.get('pass_file') == PASSES, 'configured pass file mismatch')
    require(isinstance(config.get('own_public'), list) and config['own_public'], 'own_public missing')
    after, tombstones, already, expiry = plan(params, before, config['own_public'], now)
    # The relay refuses an any-address expiry later than its load time plus the lifetime.
    require(all(record['expiry'] <= now + ANY_LIFETIME for record in after if 'any_host' in record),
            'any-address expiry beyond lifetime')
    n = len(after)
    m = sum(live(record, now) for record in after)
    address = 'any' if params['mode'] in ANY_MODES else mask(params['address'])
    summary = (f"mode={params['mode']} key={params['key'][:8]} address={address} "
               f'expiry={expiry} N={n} M={m}')
    emit(summary)
    if counts_only:
        emit('COUNTS ONLY: this relay names no applied file; '
             'an earlier queued reload with equal counts would also match')
    emit('standing before=' + standing_before)
    emit('file before=' + sha(before_data))
    # A published revocation is not proof the running relay applied it: an interrupted run may
    # have stopped before its reload. So an already revoked record, machine or any-address, is
    # re-applied.
    reapply = already and params['mode'] in ('revoke', 'revoke-any')
    if already and not reapply:
        emit('standing after=' + standing_before)
        emit('file after=' + sha(before_data))
        emit('ALREADY ' + summary)
        return 0
    # Include removed records too: expiry drift cannot obscure a concurrent outcome. A revoked
    # record is in force at no time, so its expiry cannot change a count and never blocks.
    require(not any(now - 5 <= record['expiry'] <= now + params['timeout'] + 30
                    for record in before + after if not record.get('revoked', False)),
            'expiry inside confirmation window')
    # A re-apply writes nothing: confirm the reload against the file as published.
    data = before_data if reapply else publication(after)
    standing_after = standing_digest(after, params['standing_key'], now)
    require(standing_after == standing_before, 'standing digest changed')
    for record in tombstones:
        emit(f"tombstone key={record['key'][:8]} address={mask(params['address'])}")
    # Refuse if another writer changed the file before publication.
    require(system.read(PASSES) == before_data, 'pass file changed before write')
    if reapply:
        cursor = system.cursor()
        emit('REAPPLY published revocation: reload without writing')
    else:
        cursor = system.atomic_pass(data, system.cursor)
    emit('file after=' + sha(data))
    emit('standing after=' + standing_after)
    system.run('systemctl', 'reload', SERVICE)
    deadline = system.monotonic() + params['timeout']
    expected = f'pass reload applied: {n} passes, {m} in force'
    reported = 0
    while system.monotonic() < deadline:
        applied, others = reload_outcome(system.journal(cursor), expected, sha(data), counts_only)
        for digest in others[reported:]:
            emit('SKIPPED reload of another pass file sha256=' + digest)
        reported = len(others)
        if applied:
            observed_data = system.read(PASSES)
            observed = standing_digest(records(observed_data), params['standing_key'], system.now())
            emit('standing after=' + observed)
            require(observed == standing_before, 'standing digest changed')
            require(sha(observed_data) == sha(data), 'pass file sha changed')
            check_running(system, params['expect_binary_sha256'])
            check_rule(system)
            # A counts-only match is never reported as CONFIRMED: counts cannot name the
            # snapshot that applied.
            emit(('COUNTS MATCHED ' if counts_only else 'CONFIRMED ') + summary)
            return 0
        system.sleep()
    raise Refused('reload confirmation timeout')


def remote_main(params):
    try:
        return perform(System(), params)
    except Refused as error:
        print('NOT CONFIRMED: ' + str(error))
    except Exception:
        # Never expose file data or command output through an exception message.
        print('NOT CONFIRMED: operating-system or file validation failure')
    return 1
