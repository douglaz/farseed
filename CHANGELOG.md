# Changelog

Versions follow semantic versioning for the formats in `docs/upgrade.md`: every 1.x build reads
what an earlier 1.x build wrote.

## Unreleased

### Fixed

- The example web servers and the app images send `X-Frame-Options: DENY`, and the host check asks for it, so
  no other site can show the app inside its own page. If you host the app yourself, add the header
  (`docs/release-runbook.md`).

## 1.1.0

Known limits and what was tested: `docs/release-notes-1.1.md`.

### Added

- A first visit opens on a welcome: what Farseed does, the three steps, what it costs, and how security and
  recovery work. It shows while the app still loads, sends nothing, and never appears once this browser
  holds a vault.
- T3 Code is a tool of the standard setup and the way to talk to the agents on a server, preselected
  with Hermes. After the setup, **Connect T3 Code** shows a link and its code, notices the approval by
  itself and says how to open T3 Code; it opens no port, and the server's page can disconnect it.
  Hermes, Claude Code and Codex appear in T3 Code without configuration there, and Hermes gets an AI
  key paid from the AI credit by one press and one approval. A server that is already set up gets
  T3 Code from its page and is asked to approve only what is new. A vault that uses these holds
  records in journal format 7, which earlier builds refuse unchanged (`docs/standard-setup.md`,
  `docs/upgrade.md`).
- The Standard AI Bundle is set up by fixed steps that Farseed carries, on Ubuntu, Debian and Arch
  Linux, with no AI and no AI credit. A failed step names itself and offers another try or bounded
  help from the AI, a tool the server cannot run is named on the result, and a setup an AI left
  unfinished can be finished on the same server (`docs/standard-setup.md`).
- Paid relay cluster profile with node-verified LND gRPC, a sales switch, IPv4 and
  destination-port policy, trusted PROXY v2 sources, bounded traffic, certificate rotation,
  private readiness, local pass revocation and blocking, and consistent ledger copies.
- Shell-free Nix images for the paid relay and the static served app.
- Paid relay cluster support for projected secret rotation and a validating
  Unbound sidecar. Visitor limit records expire at their window deadlines,
  and tunnels exclude the configured LND address and Service range.

### Fixed

- Connecting a server you already have no longer fills in the project's paid relay, whose pass covers only
  servers rented in the app. The page asks for the address of a relay you run and says why.
- A new vault opens on Home and no longer asks for an AI or AI credit first. The AI screen, one tap away,
  says that renting, connecting a server and the standard setup work without one.
- A standard setup that stops says what is done, why it stopped and what each way on costs: another free
  try, the restore point, or **Use AI to diagnose & finish setup** with prepaid credit or an own AI key.
  An own key entered there goes on with the step at once.
- The vault screen says what a vault is, and its passphrase warnings say what a stranger could reach. A
  rental size made from a custom offer shows the provider's name for it only where two share a region.
- The order review no longer asks for approval of an AI signing in "whenever it needs to". The approval says
  which work uses fixed scripts without AI and when an AI may run some, in the same words for a rented
  server and one you connect. The review names a ready size as its card does and shows the rent and the
  relay pass side by side.
- **Buy relay pass** reads the server's offer again first, and buys nothing when that offer is gone, changed
  or not confirmed within a minute.
- The welcome shows sooner, and a first load that stalls shows its message and **Retry** there.
- The one-tap rollback card rolls back only from a current list of restore points.
- While the relay sells a pass and none covers the server, the order button says **Buy the relay pass first** and
  leads there. It used to check the relay again and show nothing. The review also says under the price that the
  provider may add tax and a processing fee.
- A size or system that the provider stopped selling is named as such, instead of a general refusal.
- The order review says what the relay is and who runs it before it asks for its price. The full text on the relay
  and its limits is in **About this relay and its limits**.
- Renting preselects Ubuntu 26.04, the system on which a whole rented setup was completed, and keeps your own
  choice. **Check health with AI** says what it uses, and an own server entered by hand gets a suggested name.
- The Control center installs on a new NixOS server. Such a server has no `git`, which stopped the setup at
  its second step, and flakes are off, which the third step needs. The setup now asks for 13 GiB of free
  disk space, 1 GiB more than before (`docs/install.md`).
- Health readings no longer make the vault grow. A server page left open wrote a record to the vault's
  journal at every reading, once a minute, and every record is read at each unlock.
- A command that prints a lot no longer keeps a server from further work. Farseed reads an output of up
  to 256 KiB whole; of a longer one it shows the first and last lines and says where the whole output is
  on the server. Before, a very large output could exhaust the memory of the page, and of a small
  server, at every new try.
- 1.0.0 says that a vault with a standard setup was saved by a newer version, instead of a general refusal.
- Relay: large transfers in both directions at once over a connector no longer stand still until the idle limit.
- Free relay: one address can no longer take all places for connections that have not signed in yet, which kept others
  out. It holds at most 32 of the 64 (`docs/open-relay.md`).
- Relay installer: `--start` restarts a relay that already runs, so that the installed version is the one that runs.
- A vault from 1.0.0 opens again when it holds work whose check reported only an unlisted TCP port 32768 or
  above on the server's own loopback address, and that was then checked again or stopped. Builds since
  2026-12-26 no longer report such a port and refused the whole vault. Nothing in it was changed or lost. Where that report
  was the work's last step, it now reads as delivered (`docs/upgrade.md`).
- Failed sign-ins by others who use the same relay no longer keep you out of a server for some minutes. The standard
  setup turns off that waiting time where no password can sign in. On a server that is already set up the
  next setup does it, for example when a tool is added. An own setting for it in SSH's configuration stays
  (`docs/standard-setup.md`).
- The relay's reasons for giving no invoice, or no answer about a payment, are shown in the order review and
  in the renewal of a pass. When the relay cannot check a payment at the moment, the page asks twice more by
  itself, in both places, and then says not to pay again.
- When the provider changes a server's price before the Lightning invoice, the page names the earlier and the
  new price and says that nothing is charged yet. Before, only the number changed and the press seemed lost.
- A message during a renewal no longer calls the current pass active after it expired.
- Sizes paid for a whole year at once stand after those paid by the month.
- The message about a relay that limits new connections says that a relay which has just restarted can need 15 minutes.
- Going back to a restore point leaves T3 Code's connection as it is: one that was ended stays ended, also
  with a point saved while it was connected. When a rollback fails
  and the state from before it is put back, the connection comes back with it.
- A restore point of the bundle takes about 200 MB instead of 3.6 GB, so a server with a 20 GB disk has
  room for all five and for the way back. Program files are shared with the server instead of copied, and
  going back still brings the version of that time. After an update, a point keeps the earlier version's
  files. Earlier restore points stay listed and restorable.
- A service that is just starting while a restore point is saved runs again after going back to it.
- **Renew pass** is offered in the review of an order too, not only on the home screen.
- A size changed while its price is on the way stays chosen. The page says so and opens the review only
  for the price of the choice on the screen.
- A late first reply of the AI no longer replaces a screen that was opened meanwhile.
- A provider without sizes is named as such although its list of systems fails.
- The wait for a linked T3 Code starts no look after its 20 seconds.
- A server paid for on a relay pass is still registered with that relay after an order through another
  relay. The page asks again after each unlock until the relay confirms the server. It pays and orders
  nothing for that.
- After a setup: a stopped or ended setup of the standard bundle is called unfinished, and one press on
  **Finish with the standard setup** starts it without AI credit once its restore point and its
  requirements are there. A finished server says for each tool what it is, what it still needs and
  how to start it, and what was checked. A tool the server cannot run reads "not supported on this
  server" on every screen and is not preselected again. The chat names each server with its state.
  A running setup shows its step in the first view and names no AI that took no part. A failed read
  of the saved purchase no longer gives the order buttons back.
- Custom sizes with one CPU are offered when the provider has no larger ones: the whole standard bundle
  was set up on one CPU with 4 GB of memory. The size step was empty for such an offer.
- In the chat, the end of a voice load no longer erases a newer message, **Stop** during that load keeps
  the voice silent, and the note "Listening…" goes when a recording without speech ends.
- Renting a first server on an Android phone: with the keyboard open the buttons stay above it, so
  the first press counts. **Order server** says at once that the order is being placed. It, **Create
  the server** and **Get Lightning invoice** take one press until the answer comes; when none comes
  for a minute, the page reads the saved order again and then gives the button back. On return from
  paying for a relay pass the page asks the relay again by itself, with **Order server** off until
  that check ends and while the invoice is unpaid, confirms the payment in words, and says that the
  relay may be offline only after those checks. A server on a paid pass is no longer told to enroll
  a key. Work that waits only for an approval is not called paused, a normal wait after paying is no
  error, and a missing size is named.
- The command list shows one line for each command, with only what is known to be harmless: common
  programs, their subcommands, the tools, services and packages of the setup, and well-known folders.
  Everything else reads "…"; the full text stays under **Details**. The credit screen reads the balance
  when it opens, an invoice asked for meanwhile waits for that read, and all screens estimate with
  one price.
- A gateway that does not become ready on its port is no longer blamed on another gateway without
  proof, and a login user's own unit of the same name no longer counts as the service. When the
  connection goes right after **Save**, the window says why, follows that save and can be closed; a
  changed host key ends it with what to do.
- Work that stopped because the AI credit ran out has **Add AI credit** as its main button and goes on
  after the payment. The 1 USD limit of a session's AI key is named, with **New key** beside it. The
  estimate of a setup's cost, which did not hold, is gone.
- Paid relay checkout and status checks can proceed while reconciliation looks up
  other invoices. An interrupted checkout can retry with the same key until a
  verified quote is saved. Missing invoices and conflicting cancellation replies
  no longer prevent unrelated purchases.
- Paid relay tunnels survive periods without payload, reply to a client Close and
  discard queued data on policy termination. TCP keepalive and a write stall limit
  release dead connections. The relay bounds unauthenticated places
  per visitor, fairly queues shared bandwidth and screens complete DNS answers.

- Rotating a device key no longer deletes a key line because of a mismatched tag: 1.0.0 removed
  the line whose tag named the abandoned key, even when it held the key this device signs in with.
  A rotation removes lines by the key they hold, never by their tag. No edit removes the key it
  signed in with, a line whose tag names another key, or the last line that lets that key sign in,
  read the way every `sshd` since OpenSSH 7.2 reads it. A line over 8190 bytes, with
  `permitlisten`, or with the key written in another way than `ssh-keygen` does, never counts,
  because some versions refuse such lines. A rotation reserves no new key while a line holding the
  current one has a tag naming another key.
- When the vault locks while a device key is added, rotated or revoked, **Devices** says at that server after
  the unlock that the change may have been made, until its key list is read. For an added device, every
  paired server says so. Reloading the page loses that note. A key line whose tag names another
  key is shown with the key it holds and has no **Revoke**, and the last sign-in shown is always that of the key
  on the line.
- When a server loses the new key's line before a rotation has removed the old one, **Rotate this device's key**
  signs in with the old key, which the vault keeps until then, puts the new line back and finishes. Before, this
  device could no longer sign in there. If another line in `authorized_keys` still names the new
  key, or a tag on either key's line names another key, nothing is changed and the page says what to fix by hand.
- A paid relay address that is typed by hand takes its standard form before it is used: capital
  letters, a missing final slash or `:443` no longer stop a purchase.
- Device-key steps and the pairing script this release pins take the same lock on `~/.ssh`, so
  such a pairing can no longer undo a rotation. The pairing script that 1.0.0 pinned takes no
  lock, so a pairing run with it still can. Edits keep the file's owner, group and mode, verified
  before the file is replaced. After the replacement, the file is read again through the locked
  directory and must be the one written, with its bytes, before it and its directory are synced;
  otherwise the edit is reported as unconfirmed, never as done.
- A device-key edit whose answer is lost is never sent again. The page shows it as unconfirmed,
  with the key list read once afterwards, until you act.
- A rollback needs a connection because the server could change before you reconnect.
  You can still cancel a step queued by an earlier build while it remains in the queue.
- The server's cards show a rollback as the vault recorded it: open, interrupted, or its last result.
  Once a rollback is open, its window closes and the cards follow it. If it is refused, does not run
  or gets no answer before that, the approval window says so and stays until you close it. The window
  also opens for an open rollback that ends without running. The cards keep the last result, its mark
  and any available Undo.
  Undo requires a verified safety point on the list. While a rollback is open, its cards also say why
  the last check of the server failed.
- If a restore point saved for setup disappears from the server, or is found damaged, before you tap
  Start, setup asks for another one. The server's list shows the 12 newest points; one that is only
  left out of it is kept.
- Both cards keep failed checks and missing versions visible during retries and interruptions.
  Partial, incomplete and unknown results warn until a new result replaces them or you choose
  **Mark as handled** after dealing with the problem. Wait for open steps and list updates
  to finish and complete any interrupted rollback first. This browser remembers the mark for
  that vault, server and result. The restore point card keeps the result and attempt time.
  Losing saved page data brings the warning back. While a purchase is open or work is running,
  the server status names that; both cards keep the warning. If later guided work fails its
  checks, the one-tap card offers that work's own restore point and keeps the warning with it.
- A new rollback result or mark discards earlier health readings. The page checks again when
  the server is free. A reading taken since that result still counts after a reload. Marking cannot
  verify a rollback or make the server Healthy on its own.
- After an interruption, "Checking saved work after an interruption…" shows on every screen until the
  check is done. It showed only on the setup screen before.
- The AI connection and chat screens name an open work session, say whether it is running, paused,
  waiting for you or ended, with the setup screen's reason, and open that screen. They did not
  mention it before.
- When a vault does not open, the page no longer says that the passphrase is wrong: it may also be
  that the saved vault was changed, and the two look the same.
- Setup, a one-machine rental and pairing an existing server no longer ask who will use the
  server. Each machine starts as possibly serving people you do not know, recorded as that default
  rather than as your answer, so it holds no spendable keys and is bound on its own. An answer you
  gave earlier is kept.
- A completed rental whose address, relay or host key changed after its handover, by an earlier
  pairing or by a reinstall, no longer blocks later purchases.
- Work that needs a key that spends your balance explains, before the first start, that such a
  server cannot hold one, and asks who will use it. Nothing is chosen for you, and Start waits for
  your answer. A server you answered for is never asked again.

### Changed

- The Control center uses the standard NixOS cache and pinned upstream packages. A new pruned Bitcoin
  node checks for 30 GiB of free space and syncs directly from peers. First sync can take many hours
  or days. Balance and Lightning readiness checks wait for a current chain tip.
- A rented server is held to the complete set of host keys its provider published, one each of Ed25519,
  RSA and ECDSA, and may answer with its Ed25519 or its ECDSA P-256 key. Until the provider publishes the
  whole set nothing contacts the server, and a key published later is recorded and never accepted in
  its place. A server paired by hand is still held to the one key you confirmed.
- A rented server brought back by Restore is not contacted until its provider confirms its host keys.
  Only the account that rented it can ask, and the server list does not carry that account, so such a
  server normally stays disconnected in the restored vault: keep the original vault to keep using it.
- A rented server cannot be paired again: it answers only to the keys its provider published, at the
  address it was rented with. **Check host keys with the provider** asks for a set that is still missing.
- A server reinstalled from here answers to the keys that reinstall read. A pairing code no longer
  changes them or its address: pair the server under another name instead.
- Revoke on the Devices screen acts on its own server only, and removes the keys shown there under
  that label in one edit: all of them, or none if any line is refused. A key added under the label
  since, or the device's lines on another server, are left alone. The result is checked against the
  key each line holds, not its tag, and names every key still under the label: revoke it on each
  server from that server's row.
- Revoking a device on a server that does not answer no longer waits for it: nothing is removed
  there, and the page says so. Revoke it again once the server answers. A removal that 1.0.0 saved
  for later no longer runs by itself; the Devices list shows it, also for a server removed from the
  list, until a read of that server finds no line under the label, which settles it without
  sending an edit.
- Revoking a device is refused, with nothing removed, when the only line that lets this device in
  has an option such as `from=`, `command=` or `expiry-time=` ("no eligible signer entry was
  found"). Options that leave a step working, such as `no-pty`, `restrict`, or a `permitopen` with
  a decimal port, still count.

### Upgrading

- The pairing script now needs `flock` (util-linux) and refuses an `authorized_keys` that is a
  symbolic link, as device-key edits already did in 1.0.0. The page pins the new script's commit.
  **Show devices** still reads a link to a regular file, as 1.0.0 did; a link to anything else,
  or to nothing, is refused. It also reads the file when `~/.ssh` can be searched but not listed,
  as 1.0.0 did; edits need to list and lock it, and refuse.
- The vault journal has a format 6 for the records 1.0.0 cannot read: a relay pass purchase,
  renewal or rollover, a cancelled unpaid order, a rental approval with its profile revision, a
  target brought back by Restore under that revision, a machine order's create record and the
  proof that it failed before it was sent, a server class chosen by default, and server deletion
  records. Format 7 holds the records of T3 Code. This build reads formats 2, 4, 5, 6 and 7 and
  writes every other record as format 5. Once a vault holds a format 6 or 7 record, 1.0.0 refuses it
  unchanged with "This vault was saved by a newer version of Farseed". See `docs/upgrade.md`.
- An exported server list now records how each host key was learned and which keys a reinstall retired,
  and Restore keeps them. Older lists stay accepted. 1.0.0 refuses a list exported by this version.
- Going back to 1.0.0 resumes any removal 1.0.0 saved for later that is still pending, and it
  removes every Farseed line under that label on that server, including a device enrolled there
  under the same name since. See `docs/upgrade.md`.
- Rust API: `Tagged` gains `key`, so struct literals need it. `Store::rotate_begin` takes the
  server's key list. `Access::Remove` selects by the key on the line, and its `fingerprint` may
  name several keys separated by commas. `Store::revocation` no longer records a `RevokePending`.
  A removal's script comes from `Access::command_as`, with the key the session signs in with;
  `command()` refuses removals. `Problem`, `once`, `Access::ending` and
  `Store::revocations_settle` are new.

## 1.0.0

Version 1.0.0-rc.2 released as final. Version metadata, packaging, documentation and release checks
were updated. App and relay behavior is unchanged.

## 1.0.0-rc.2 (release candidate)

Fixes from the validation of rc.1 on lab servers and a real phone. No new features; the vault
format and the relay configuration are unchanged.

### Fixed

- On a full disk, Start waits with the disk check to copy, and a step the server refuses with "No
  space left on device" says the disk is full instead of giving no reason.
- **Fix a problem** plans from what the server runs; the AI bundle's recipes join only for tools
  verified on that server.
- What you asked for in the chat becomes the editable goal of the server it leads to, rented or
  saved.
- After a reload or unlock, a task waiting for the AI key says so, with the button in its card.
- The work card of a rented server says what Remove says: it runs until its paid period ends, and
  nothing is cancelled with the provider.
- The relay entry is redrawn after a pasted pairing code; the own-key restore screen is titled for
  the key; clearer wording for a short key, a refused key, known pauses and where Lock is; buttons
  and the server switcher no longer wrap on small phones.
- The re-pair action stays in place while the health card refreshes.
- Relay configuration, missing Compose settings, installer arguments and app settings name the
  field to correct.

### Documentation

- QUICKSTART's pairing steps match the screens.
- How to add a rented server to your own relay (`docs/open-relay.md`), what `poc-defaults.json`
  holds and where it goes (`docs/install.md`), the Docker mounts for your own certificate and that
  file (`packaging/docker/README.md`), and the macOS relay account and folders.
- The release notes list "no renew or delete in the app" among the renting limits.

## 1.0.0-rc.1 (release candidate)

The first release candidate. See the [rc.1 release notes](https://github.com/douglaz/farseed/blob/v1.0.0-rc.1/docs/release-notes-1.0.md) for its rulings and known limits.

### Added

- Install paths for self-hosters: `packaging/install.sh` for Debian and Ubuntu, an Arch `PKGBUILD`,
  a static Linux relay binary, a Docker `compose.yaml` with relay and app images, a launchd template
  for a macOS relay or connector host, and a source archive that builds without `git`
  (`docs/install.md`).
- `farseed-relay --version`; the three crates carry real versions.
- The relay's audit line names the full client key, target, route, start and end, and bytes each
  way.
- `SHA256SUMS` beside every served build; two builds in the pinned shell are byte-identical,
  wherever the checkout and the Cargo home are.
- `SECURITY.md`, and an offline scan of `Cargo.lock` against a pinned advisory snapshot in CI.
- The 1.x upgrade contract (`docs/upgrade.md`) with a golden vault every later build must open.
- `scripts/preflight-release.sh --dry-run`: builds every artifact, writes checksums, runs the install
  matrix and prints the switch-on checklist.
- `farseed-relay licenses` prints the relay notices. The app and Arch package carry their own
  copies. The locally built images include the application notices, and the app image lists its
  base image components. The optional voice files carry their own notices.
- The dry run installs from the finished release files alone on Debian, Ubuntu and Arch, and builds
  and installs the whole Arch package from them.
- `packaging/docker/compose.voice.yaml` serves optional voice files you prepared.

### Security

- Updated libraries that handle TLS, SSH, signatures and JSON, closing eleven advisories: `rustls`
  0.23.46, `rustls-webpki` 0.103.16, `curve25519-dalek` 5.1.0, `p521` 0.14.1, `ecdsa` 0.17.1,
  `elliptic-curve` 0.14.3, `crypto-bigint` 0.7.12, `ctutils` 0.4.9 and `serde_json` 1.0.157. Two
  advisory exceptions remain, each requiring a breaking upgrade (`SECURITY.md`).

### Changed

- Renting a server is labelled "Preview" in the app.
- The vault journal is format 5: an own-endpoint inference key is kept, encrypted, as a held value so
  output read after a reload is protected before the key is entered again.
- Kept task and delivery details follow a holdings stamp, and the assembled page is checked as a
  whole against held values.
- A vault from a newer Farseed is refused unchanged with a plain message.
- The README is a short self-hoster's guide; the former README, mostly harness and gate evidence,
  moved unchanged to `docs/internals/README.md`, and the reviewer walkthrough moved from
  `QUICKSTART.md` to `docs/reproduce.md`.

### Earlier work in this candidate

Phone-first setup and repair of existing and rented servers; the inference gate as the first screen
with local voice in English, Portuguese and Spanish; one-command POSIX pairing with plain-English
diagnostics; free live health and one-tap rollback; multi-device keys, server re-pair and offline
resilience; a 12-word vault restore; and the self-hostable relay with its reverse connector.
