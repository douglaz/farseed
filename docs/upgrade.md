# Upgrading through 1.x

Farseed 1.x keeps your vault, your pairings and your restore points across upgrades. This page is
the contract: the formats a later 1.x build reads, what it does with a format it does not know,
and the order to upgrade a relay in.

## The formats 1.x keeps

Every 1.x build reads everything an earlier 1.x build wrote. A build that meets a format newer than
it knows refuses it with a plain message and changes nothing.

| Format | Where it lives | 1.0 | Rule |
| --- | --- | --- | --- |
| Vault envelope | `envelope.json` in the browser's private storage | version 1: purpose `local`, PBKDF2-SHA256 with 600,000 iterations, AES-256-GCM wrapped data key | A later envelope version is refused before the passphrase is tried. |
| Vault journal | numbered records beside the envelope, each AES-256-GCM sealed and chained to the one before | journal format 5 written, format 6 for the records 1.0.0 cannot read, and format 7 for the records of T3 Code; formats 2, 4, 5, 6 and 7 read | A record in a later format stops the unlock with "This vault was saved by a newer version of Farseed" and "Data was left unchanged". A change an earlier 1.x build cannot read raises the format. Only a record 1.0.0 cannot read is written as format 6 or 7, so a vault that holds none stays readable by 1.0.0 (the lists are below). |
| Pairing code | pasted or scanned when you pair a server | `farseed-pair-v1:` and `farseed-pair-v2:` | Both stay accepted for all of 1.x. |
| Server list export | `farseed-servers-v1:` text | v1 | Restore checks it against the vault's seed and refuses another vault's list. After 1.0.0, a server's entry may carry `host_pins`; lists without it stay accepted, and 1.0.0 refuses a list that has it ([below](#pinned-host-keys)). |
| Device access request | `farseed-access-v1:` text | v1 | Read by the device that authorizes the new one. |
| Restore point | `farseed-restore-point-v1` manifests on each server | v1 | Every 1.x build lists and prunes v1 points and restores those of earlier builds. Points of the bundle made after 1.0.0 share Hermes' and Codex' program files with the server (`docs/standard-setup.md`). An earlier build lists and prunes such a point; asked to go back to it, it says that the point is damaged and changes nothing. |
| Diagnostic code | `farseed-diag-v1:` text from `pair-machine.sh --check` | v1, 14 fixed fields | Carries no secret; older codes stay readable. |
| Relay wire | `v1/tcp/<host>/<port>`, `v1/agent`, `v1/agent/session/<id>` and their AUTH | v1 | A 1.x page talks to any 1.x relay. A new wire version would live beside v1, not replace it. |
| Relay configuration | `relay.toml` | the keys below | Unknown keys are refused, so a key is never silently ignored. New keys are optional with a default. |

`relay.toml` keys in 1.0: `url`, `listen`, `tls_cert`, `tls_key`, `auth_skew_secs` (default 120),
`max_sessions_per_client` (default 16), `idle_timeout_secs` (default 600), and the tables
`[[client]]` (`pubkey`, `destinations`), `[[direct]]` (`target`, `address`) and `[[agent]]`
(`pubkey`, `targets`).

The repository keeps a vault made by the 1.0 release candidate
(`tests/fixtures/golden-vault-1.0/`). Every later build opens it in `cargo test`
(`golden_vault_1_0_opens_with_its_records_and_keeps_appending`). The M13 fixture
(`tests/fixtures/golden-vault-m13/`) also opens and accepts new records. A copy with a later envelope
or journal format is refused unchanged (`golden_vault_newer_format_is_refused_unchanged_with_a_plain_message`).

`tests/fixtures/task-vaults-1.0.json` holds six small vaults that 1.0.0 wrote, each with a task that went through
its checks: delivered, paused on findings, checked again, or stopped
(`completion_1_0_task_vaults_open_and_keep_appending`). The journal keeps what a check read, not the
verdict, so every unlock judges it again. A change to that rule must still read what an earlier build
wrote after its own verdict.

## Upgrading the app

Serve the new `dist/served` in place of the old one and check it against its `SHA256SUMS`. Phones
pick it up on their next load; the vault opens as before. Going back to an older 1.x app is safe
only if the newer one has not written a record in a newer journal format; if it has, the older app
refuses the vault unchanged, and the newer app opens it again.

Going back to 1.0.0 resumes every device-key removal that 1.0.0 saved for a server that did not
answer and that is still pending. Such a removal names only a label, so 1.0.0 removes every Farseed
line under that label on that server, including a device enrolled there under the same name
since. Later builds never run it: the Devices list shows it until a read of that server finds no
line under the label, which settles it. A server removed from the list keeps its saved removals in
the vault, so Devices also lists such a server while one waits, and **Show devices** reads it
without changing anything there. Before going back, tap **Show devices** and check that no such
removal is listed under any server.

After 1.0.0, the journal gained format 6 for the records 1.0.0 cannot read: a paid pass purchase,
its renewal and its rollover, an unpaid order you cancelled, a rental approval (it names its setup
profile revision), a server brought back by Restore under that revision, a server class chosen by
default (see below), a machine order's create record and the proof that it failed before it was
sent, server deletion records, a host-key observation that no other record carries, and the goal
of the standard setup, which every other record of that setup follows (earlier builds wrote it as
format 5, which 1.0.0 refuses with a general message). A later build reads formats 2, 4 and 5 as before and writes format 6 only for those
records. Once your vault holds one, 1.0.0 refuses the vault with "This vault was saved by a newer
version of Farseed" and "Data was left unchanged"; reopen it with the later build to continue
(`a_format_5_reader_refuses_a_format_6_record_unchanged`, and in a real browser's private storage
`scripts/check-format-refusal.mjs`).

Format 7 holds what a build that reads format 6 cannot: a setup that names T3 Code or gives Hermes an
AI key, requirements that a new tool adds to the approved ones, a restore point or log read
that names T3 Code, and each step that connects T3 Code (only which step, never the link or its code). A vault gets its first such record when you start one of these; until then the earlier build
still opens it. Afterwards that build refuses the vault with the same two messages, unchanged.

Setup and rentals record that default class. Pairing an existing server by its code or address
records it from this build on. A build between 1.0.0 and this one still asked when it paired a
server, and a server taken from another vault's list keeps the class the list names: both are
recorded as an answer, which 1.0.0 can read, and they replay unchanged.

### Pinned host keys

A server's pinned host key needs no record of its own: the record that saves the server, pairs it
again, hands over a rental or reinstalls it carries the pin, and each unlock works out the pins from
those records. So the pin changes nothing in what pairing and re-pairing write, and a vault from any
earlier 1.x build opens. What pairing a new server does write differently from this build on is the
default class above. A rental that an earlier build handed over without a complete published set of
host keys stays listed but is not contacted until its provider publishes one: **Check host keys with
the provider**, on the server's page, asks. That holds too where an earlier reading was complete and the
last one before the handover was not. A rental, or a server reinstalled from here, that an earlier build
paired again keeps that record as history only: it is held to the keys its provider published or the
reinstall read, and reached at the address, port and relay it had before. Records that build wrote
later still open: a purchase after such a handover, or a relay registration at the re-paired address,
which then counts for that address only.

A `host_pin` record, in format 6, holds an observation those records cannot: a reset and the keys read
before and after it, keys a server introduced itself with, keys its provider published, a reinstall,
or a check after Restore. It is written before it is used and only when it changes what is known, so a
refused key, or a connection to a key already pinned, writes nothing. The one connection that writes
is the first to answer with the key a reset was expected to produce, which confirms the reset. In the
page, a rental writes one when its provider publishes a key it had not published before, and a restored
rental writes one when its provider answers about its keys. A `host_pin` record marked with an earlier
format is refused.

The exported server list carries each server's `host_pins`: how each host key was learned, every key
published, which installation each belongs to, and so which keys a reinstall retired, and whether
anything but your own pairing ever set its keys (`managed`). A rental's
entry also names its provider and machine number. Restore brings all of it back, in a format 6 record:

- A key retired by a reinstall stays refused.
- A rental is not contacted until its provider confirms its saved keys
  ([provisioning](provisioning.md)).
- A server you paired yourself is contacted on its saved key, as before, and may be paired again.
- A server that was reinstalled from here answers to the keys that reinstall read. A pairing code
  does not change them: pair it as a new server under another name instead.

A list exported before `host_pins` existed says nothing about where a key came from. Restore accepts it
and connects only to the exact key it names, recorded as one of unknown origin. It cannot tell that
such a server was a rental or had been reinstalled, so nothing is held back; export a fresh list to
carry the history. Restore runs a history again from its first event. A list whose `host_pins` do not
come out the same, or do not hold the saved key, is refused whole, and nothing is saved.

M14 reads format 4 from M13 and appends format 5 records when it next saves to the journal. M13
refuses a format 5 record with “unknown journal version” and “Data was left unchanged”. Reopen
the vault with M14 to continue.

## Upgrading a relay

Because `relay.toml` refuses unknown keys, the order matters:

1. Install the new binary beside the old one (`packaging/install.sh` verifies its checksum first).
2. Run `farseed-relay check-config --config /etc/farseed-relay/relay.toml` with the new binary.
   Fix anything it reports before going on; the running relay is untouched.
3. For systemd, install the checked binary at the service’s configured path and run
   `systemctl restart farseed-relay`. For Docker Compose, put the checked binary at the path
   selected by `FARSEED_RELAY_BINARY` and run `docker compose up -d --build`. Open sessions end.
   Phones reconnect when you next use them.
4. A reverse connector reconnects by itself after the relay restarts. Upgrade the connector the
   same way, in any order relative to the relay.

To roll back, put the previous binary back and restart. The relay keeps no state of its own
besides `relay.toml`.

## Upgrading a managed server

Nothing to do: Farseed talks to your servers over SSH with recipes it ships, and restore points
written by an earlier 1.x build stay listed and restorable.
