# Specification amendment: the any-address pass (interim)

This file proposes changes to the paid-tcp-relay specification at commit `9684fcb`. It is not
applied there. Each section below names a file of that repository and gives the exact text to
insert or replace, in the order the file reads. This crate implements the any-address rules
below for `/v1/` (`relay/README.md`, "The any-address pass (interim)"). It does not implement
the published text's parts that have no wire yet: no purchase, no signed recording or
revocation (`F2`), and a hand revocation or expiry refuses new admissions but does not close
open sessions. No conformance is claimed.

## What it changes, in brief

The published text defines no wildcard: a pass reaches only the destinations recorded against
it (`DST-1`), and a hand-recorded pass must not be unbounded (`PAS-6`). The amendment allows one
narrow exception, for the interim before signed destination recording (`F2`) exists: an
**any-address pass**, hand-recorded, whose destination set is "every public address literal on
port 22", under these limits, all enforced by the relay itself:

- an explicit marker with an empty destination list, and nothing else that widens a pass;
- an expiry no later than `relay.any_lifetime` after the relay validates the record;
- port `relay.any_port` (22) only, address literals only, no DNS resolution;
- every `DST-4` refusal unchanged, applied after normalization;
- at most `relay.any_new_destinations` new destinations per `relay.any_window` per key;
- at most `relay.any_connections` concurrent connections per key;
- `DST-3` pacing unchanged;
- at most one rate-limited line per tripped limit, naming only the limit.

It is also an exception to payment, for this pass alone: an any-address pass is not bought, so
`PAS-1`'s purchase does not arise for it, even on a relay offered to others, which the
no-charge rule (`PAS-7`) does not cover. `PAS-1`, `PAS-6` and `PAS-7` say what they said
before about every other pass.

What stays forbidden: a wildcard, prefix, range or name pattern in a destination list; an
empty list without the marker; an unbounded or over-long expiry; any port but
`relay.any_port`; any DNS name; every address `DST-4` refuses; any other connection record.
No frame, reason string, close code or check order changes, so under `WIR-3` the change stays
within `/v1/` and applies to `/v2/` alike.

## `01-wire-protocol.md`

In **WIR-6**, replace items 4 and 6 with:

```markdown
4. **destination** — the destination is in that pass's recorded set (`PAS-4`: the record is
   the authorization), or, for an any-address pass (`PAS-11`), its port is `relay.any_port`,
   its host is a numeric address and `DST-9`'s new-destination window admits it;
```

```markdown
6. **pace** — the pass's pacing and window cap allow a dial now (`DST-3`), and for an
   any-address pass `DST-9`'s connection cap allows another connection.
```

At the end of **WIR-7**, append:

```markdown
For an any-address pass (`PAS-11`), check 4 refuses with `destination` a port other than
`relay.any_port`, a DNS name, and a new destination the new-destination window cannot admit
(`DST-9`). Check 5 is unchanged: `DST-4` refuses a forbidden address with `address`. Check 6
refuses with `pace` a dial that `DST-3`'s pacing or `DST-9`'s connection cap cannot admit. The
first failing check gives the reason. These are the existing reasons and close code: no frame,
reason string, close code or check order changes.
```

## `02-pass.md`

At the end of **PAS-3**, append:

```markdown
An any-address pass (`PAS-11`) records no destinations; its record states the rule `PAS-11`
gives instead.
```

Replace **PAS-6** with:

```markdown
**PAS-6** A relay operator MAY record a pass by hand — a key's public half, its destination set
and **an expiry** — for a holder enrolled out of band. A hand-recorded pass MUST NOT be
unbounded: it carries an expiry, and its destination set is a list of recorded hosts or,
only as `PAS-11` permits, the any-address rule under that rule's limits. No wildcard, prefix,
range or pattern is a recorded host. Every other rule applies to it unchanged: `WIR-6` runs
the same checks, and `DST-4` refuses the same addresses. Hand recording is how a consumer's
first stage enrols before the purchase flow exists; it is not a second access system.
```

At the end of **PAS-7**, append:

```markdown
An any-address pass (`PAS-11`) is not bought, even on a relay offered to others. That exception
is `PAS-11`'s alone, under its limits, and changes nothing this rule, `PAS-1` or `PAS-6` say
about any other pass.
```

At the end of **PAS-8**, append:

```markdown
For an any-address pass (`PAS-11`) the published bounds are its expiry and its `DST-9` limits.
```

After **PAS-10**, insert:

```markdown
**PAS-11** **Any-address pass (interim).** Until the recording message of `F2` exists, an
operator MAY hand-record (`PAS-6`) a pass whose destination set is every numeric address on
port `relay.any_port` that `DST-9`'s new-destination window admits, instead of a recorded
list. `DST-4` still refuses forbidden addresses, at check 5 with `address`. Such a pass:

1. MUST state it in its record: an explicit any-address marker together with an empty
   destination list. The marker set to false, the marker with any listed destination, and an
   empty list without the marker are invalid records;
2. MUST carry an expiry no later than `relay.any_lifetime` after the relay validates the
   record, checked again at every load or reload; an extension is a new record under the same
   bound;
3. reaches only port `relay.any_port`, and only destinations named by a numeric address in
   `WIR-1`'s canonical form. The relay MUST NOT resolve a DNS name for it (`DST-5`);
4. is paced under `DST-3` unchanged, and limited by `DST-9`'s new-destination window and
   connection cap, each settable per record only within its published range.

A relay holds at most one any-address pass per key. A relay MUST treat an any-address key as
public: a consumer may serve it to every user, so its limits bound the whole deployment and
not one holder. Revoking it by hand refuses new admissions for every user of it at once. That
is not `PAS-5`'s signed revocation, which needs `F2`, so under `/v1/` the connections it
already admitted continue until they end or the relay restarts; `PAS-9` governs `/v2/`. An
operator MUST NOT record a revoked any-address key again, including after removing its
revoked record. An any-address pass is not bought: `PAS-1`'s purchase does not arise for it,
even on a relay offered to others, which `PAS-7` does not cover. This payment exception is the
any-address pass's alone: `PAS-1` and `PAS-7` govern every other pass unchanged. An
any-address pass is an exception to `PAS-1`'s purchase,
`DST-1`'s recorded set and `DST-2`'s any-port rule, and to nothing else: `WIR-6` runs every
check, `DST-4` refuses the same addresses, and `OPR-5` applies with only the exception it
states. It is retired when `F2` lands (`F7`).
```

## `03-destination-policy.md`

Replace **DST-1** with:

```markdown
**DST-1** A pass reaches only the destinations recorded against it (`PAS-4`), or, for an
any-address pass (`PAS-11`), a numeric address on port `relay.any_port` that `DST-9`'s
new-destination window admits. A destination outside that set MUST be refused with reason
`destination` (`WIR-7`) before any dial. `DST-4` at check 5, and `DST-3` and `DST-9`'s
connection cap at check 6, still apply with their own reasons.
```

At the end of **DST-2**'s first paragraph (after "no equal-view claim is available until that
route is demonstrated."), append:

```markdown
An any-address pass (`PAS-11`) is the one exception: it reaches port `relay.any_port` only, so
the relay's view through it is not the world's. A consumer MUST NOT present an observation
made through an any-address pass as outside-in port coverage or verification; it shows
reachability of that one port and nothing more.
```

At the end of **DST-3**'s second paragraph (after "neither logs nor backups may preserve
past-window dial history."), append:

```markdown
The same applies to `DST-9`'s new-destination window.
```

At the end of **DST-4**'s first paragraph (after "a hand-recorded pass (`PAS-6`) obeys the same
rule."), append:

```markdown
For an any-address pass (`PAS-11`) the relay applies this rule to the requested literal; an
IPv4-mapped, IPv4-compatible, NAT64, 6to4, Teredo or other IPv4-embedding IPv6 form is refused
whether or not the embedded IPv4 address is public, and the relay's own addresses are refused
in every form.
```

At the end of **DST-5**, append:

```markdown
An any-address pass names no DNS destination: a name is refused with `destination` at check 4
and never resolved.
```

At the end of **DST-8**, append:

```markdown
An unpaid any-address pass (`PAS-11`) whose key a consumer serves to every user has no
economic bound. Whoever copies the key can reach port `relay.any_port` on up to
`relay.any_new_destinations` new public addresses per `relay.any_window` from the relay's
address, dial each as `DST-3` allows, hold `relay.any_connections` connections, and thereby
deny the pass to every other user of it. What bounds it is `DST-9`, `DST-3`, `DST-4`, its
expiry and revocation, and nothing else; the operator states that residual (`OPR-1`).
```

After **DST-8**, insert:

```markdown
**DST-9** An any-address pass (`PAS-11`) is limited per key by the relay itself, not only by a
firewall:

- **New destinations.** At most `relay.any_new_destinations` distinct destination addresses
  per `relay.any_window`. A destination counts by its latest admission: one admitted within
  the window does not count again, and it leaves the window when a full window passes without
  admitting it. A new destination the window cannot admit is refused at check 4 with
  `destination`. Only an admission that passed all six checks adds a destination, so a refused
  request MUST NOT grow this state. The state is bounded per key by its limit and per relay by
  `relay.any_tracked_max`, is held only in memory as current-window pacing state (`OPR-5`),
  and survives pass reloads, including a re-issued, removed and re-added, or refused one.
- **Connections.** At most `relay.any_connections` connections of the key at once, counted
  from admission until the connection ends for any reason, refused at check 6 with `pace`.
  The cap MUST leave connection capacity for other passes.

A record MAY set `relay.any_new_destinations`, `relay.any_window` and `relay.any_connections`
for itself within `relay.any_new_destinations_range`, `relay.any_window_range` and
`relay.any_connections_range`; a value outside its range invalidates the record. `DST-3`'s
per-destination pacing applies unchanged. These limits bound how fast the pass can sweep the
address space and how much of the relay it occupies; they do not make it a recorded pass.
```

## `04-operation.md`

At the end of **OPR-1**, append:

```markdown
An any-address pass (`PAS-11`) removes two parts of that combination, recorded destinations
and payment, for the one key it names. Under it the relay forwards to port `relay.any_port` of
public addresses for anyone holding that key, bounded only by `DST-9`, `DST-3`, `DST-4`, its
expiry and revocation. It is permitted only as the interim measure `PAS-11` describes, and an
operator using it MUST say so in its declaration and to its holders, with the residual
described in `DST-8`.
```

At the end of **OPR-5**'s second paragraph (after "including through public version history or
indiscriminate backups."), append:

```markdown
**Limit lines.** A relay serving an any-address pass MAY write one line naming which `DST-9`
limit refused an admission, at most one line per limit per `relay.any_log_interval`. The line
MUST NOT carry a key, an address, a count, a client attribute or any other value. Its retained
time is the only event-derived value this permits, and only for this purpose; the operator's
declaration MUST list these lines. Nothing else about connections is written.
```

At the end of **OPR-7**, append:

```markdown
The any-address pass's figures (`PAS-11`, `DST-9`, `OPR-5`) live there too, each with its
permitted range where a record may set it.
```

## `bundle/timing.toml`

After the `window_cap` line and its `max_destinations` comment in `[relay]`, insert:

```toml
any_port = 22                          # the only port of an any-address pass (PAS-11)
any_lifetime = "744h"                  # latest expiry after the relay validates the record (PAS-11)
any_new_destinations = 30              # per any-address key, new destinations per any_window (DST-9)
any_new_destinations_range = [1, 60]   # what a record may set (DST-9)
any_window = "15m"                     # the new-destination window (DST-9)
any_window_range = ["15m", "24h"]      # what a record may set (DST-9)
any_connections = 16                   # per any-address key, concurrent connections (DST-9)
any_connections_range = [1, 32]        # what a record may set (DST-9)
any_tracked_max = 7680                 # per relay, remembered any-address destinations (DST-9)
any_log_interval = "1m"                # at most one limit line per limit per interval (OPR-5)
```

## `05-conformance-checklist.md`

In **CNF-6**, after "an unauthenticated open to an arbitrary destination is refused before any
dial.", insert:

```markdown
An any-address pass (`PAS-11`) is a pass that needs no payment: a caller holding its key is
admitted within `DST-9`'s limits, and this item's refusals still apply to every key without a
valid, unexpired, unrevoked pass.
```

In **CNF-12**, after "an eligible recorded destination on a non-SSH port, which succeeds.",
insert:

```markdown
For an any-address pass these expectations do not apply: an undeclared public address on port
`relay.any_port` is admitted within `DST-9`, and every other port is refused with
`destination` (`PAS-11`, `CNF-23`, `CNF-24`).
```

In **CNF-16**, after "Deliberately enabling any retained event-derived metric, an event record
or a reconstructing series must fail the check, even without identifying labels.", insert:

```markdown
The one exception is the `OPR-5` limit lines of an any-address pass: the check confirms that
each carries only the limit's name and its time, at the permitted rate (`CNF-26`), and any
other retained event-derived value still fails it.
```

After **CNF-21**, insert:

```markdown
## Any-address pass (interim)

- [ ] **CNF-22** An any-address record loads only in the form `PAS-11` requires: the explicit marker
      with an empty destination list loads. The marker set to false, the marker with a
      listed destination, a missing list, a wildcard, prefix or range as a destination, an empty
      list without the marker, a missing or zero expiry, an expiry later than
      `relay.any_lifetime` after validation, a limit outside its range, a limit on a record
      without the marker and two records for one key are each refused, and a refused reload
      keeps the whole previous set. Records written before the amendment load with unchanged
      meaning. (`PAS-6`, `PAS-11`, `DST-9`)
- [ ] **CNF-23** Through an any-address pass, a port other than `relay.any_port` and a DNS name
      are refused with `destination` and no resolver query. Every `DST-4` range is refused with
      `address` before any dial, including the IPv4-mapped, IPv4-compatible, NAT64, 6to4 and
      Teredo forms of forbidden and of public IPv4 addresses and the relay's own addresses in
      both families; a public literal on `relay.any_port` succeeds. (`PAS-11`, `DST-4`, `DST-5`)
- [ ] **CNF-24** Drive new destinations at the window's edges: the limit admits exactly
      `relay.any_new_destinations` per `relay.any_window`, a repeated destination does not
      count again, and a destination leaves at the edge. Refused requests of every kind leave the
      state unchanged; the per-key and `relay.any_tracked_max` bounds hold. A reload that
      re-issues, removes and re-adds, lowers or refuses the pass refunds nothing. Record what a
      restart does to the state (`DST-3`). (`DST-9`, `DST-3`)
- [ ] **CNF-25** The connection cap refuses the connection beyond `relay.any_connections` with
      `pace`, and releases a slot when a connection ends by client close, protocol error,
      destination EOF, failed or timed-out dial, idle timeout and a client leaving mid-dial.
      Other passes are unaffected. (`DST-9`)
- [ ] **CNF-26** A tripped limit writes at most one line per limit per
      `relay.any_log_interval`, naming only the limit, with no key, address, count or client
      value; nothing else is written per connection. (`OPR-5`)
- [ ] **CNF-27** The operator's declaration publishes the any-address pass's expiry and limits,
      states that its key is public and states the `DST-8` residual. (`PAS-8`, `PAS-11`,
      `OPR-1`)
```

## `CONTEXT.md`

In **Pass**, replace "recorded destinations, expiry, pacing (`PAS-3`)." with:

```markdown
recorded destinations, or for an any-address pass the `PAS-11` rule, expiry, pacing (`PAS-3`).
```

## `06-open-findings.md`

After **F6**, insert:

```markdown
**F7. OPEN — retiring the any-address pass.** (`PAS-11`, `DST-9`, `OPR-1`, `OPR-5`.) The
any-address pass exists because every rented machine otherwise needs a hand-recorded pass
before a consumer can reach it. It removes recorded destinations and payment for one key that
a consumer serves to every user, so its limits are deployment-wide: one holder can spend the
window or the connection cap for all. Its limit lines are the only record, and they attribute
nothing: no key, address, client or time finer than the line. What is undecided is when it
ends: the expected answer is when `F2`'s signed recording message lands and a consumer records
each machine under its own key, at which point `PAS-11`, `DST-9` and the `OPR-5` limit-line
exception are removed in one commit.
```
