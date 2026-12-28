# Farseed 1.0 release notes

Install Farseed `1.0.0` with `docs/install.md`. You build the images and serve the app yourself.

## What has been tested, and what has not

- **Tested in the project's lab:** the release files install on fresh Debian, Ubuntu and Arch
  containers, the Arch package builds from the source archive, Docker Compose serves the app and
  the relay, a browser pairs a server through each, and two builds of the release on one machine, from
  different paths with different Cargo homes, give the same bytes.
- **Not yet verified outside the lab:** an installation by someone else on their own machines, a
  physical phone through a whole setup, and the third-party tool installers (the Standard AI
  Bundle) against their live download sites for this release.
- **macOS:** the macOS CI job builds the relay and connector and tests TLS trust on loopback with
  the platform certificate bundle. A connection from a Mac to a separate Linux relay with a
  publicly signed certificate and the launchd templates still need validation
  (`docs/install.md`, "macOS").

## What 1.0 is

- **Core:** a phone browser connects servers you already have, through a relay you run, and works
  on them with an inference endpoint: your own HTTPS chat completions endpoint, or
  the built-in prepaid credit the first screen offers. Both are part of 1.0, not previews; the
  credit's limits are listed below. Payments, pairings and proposed changes need approval. Health
  and verification checks can run automatically.
- **Preview:** renting a server from the app. It works, and the app labels it "Preview"; its known
  limits are below.
- **Relay:** self-hosted only. You run `farseed-relay` yourself (`docs/install.md`); the project runs
  no public relay for 1.0, so 1.0 is not yet a one-tap product for someone with no relay.
- **Supported:** Android Chrome and desktop Chromium browsers. iOS Safari and Firefox are not yet
  verified. macOS is supported as a host for the relay and its connector, not as a server Farseed
  manages. Servers Farseed manages are Linux with systemd (Debian, Ubuntu, Arch).

## Security rulings

The table covers P0 and P1 items open at the release base (`main` with M13, `5d9f665`) and open
items from candidate maintenance, along with the Control center release checks. "Fixed" items are
closed. "Accepted" items stay open with the limit stated, including checks accepted for local
verification with a prerequisite for publication.

| Item | Rating | Ruling | Reason |
| --- | --- | --- | --- |
| twr-n94jd | P1 | Fixed | The paid relay refuses to start when its passes or blocks are missing or empty while a kept copy holds them or cannot be read, so an empty volume no longer replaces the good copies. |
| twr-wywx1 | P1 | Fixed | Custom server offers show ready sizes and quote the selected size before order approval. |
| twr-uyd | P0 | Fixed | Kept task and delivery details now carry a holdings stamp; the page draws one only while no newer holdings were reported and reads it again otherwise (`docs/output-protection.md`). |
| twr-t1rrv | P0 | Accepted, not reachable | A saved-card path in the machine provider's own code. Farseed pays by Lightning only, so it never runs this path. Reported to the provider privately; not blocking. |
| twr-tbj | P1 | Fixed | The vault keeps an encrypted copy of each own-endpoint key as a held value, so output read after a reload is protected before the key is entered again. |
| twr-xkh51 | P1 | Fixed, with a stated limit | The worker checks the assembled app content before it becomes visible, including held values formed across separate parts. The yes/no reply can confirm a guessed held value to compromised page script (`twr-6gdbr`). |
| twr-g5tf6 | P1 | Accepted, with the limit stated | The browser itself can send an inference request a second time when a reused HTTP/1.1 connection drops before any reply. Page and worker fetch options offer no control over this resend. The integration has no provider-backed request deduplication. Limit: one such drop can bill one extra turn within the turn’s token cap. |
| twr-82fhk | P1 | Accepted, preview | The same browser behaviour for a provider purchase or invoice request while renting. The app's messages say the browser may have sent it twice. Renting is labelled preview. |
| twr-ijx | P1 | Accepted, preview | Only vaults that entered an existing provider account before 1.0 can have provider-side automatic renewal; the served worker refuses new entries for existing accounts. The purchase card shows the provider's renewal flag when available. The app cannot tell what will fund the renewal or turn it off. |
| twr-u4m | P1 | Accepted, preview | Credit the provider returns to an account the app made (for example a refund) cannot be spent or withdrawn from the app. |
| twr-iakoh | P1 | Accepted, preview | Provider-side: a repeated invoice request can create a second unpaid invoice. A provider fix exists and is offered upstream; it is not in every provider deployment. |
| twr-1nb50 | P1 | Accepted, preview | Provider-side: a repeated invoice request after an exchange-rate refresh gets a second unpaid invoice. |
| twr-f1dl2 | P1 | Accepted, with the limit stated | Owner ruling of 2026-12-07 ("ship the rest, list as is"): every saved server keeps its Start button and connection facts in each report, about 750 bytes per server ever saved. |
| twr-urojq | P1 | Accepted, with the limit stated | A feature that needs scoping: services added later by control-center recipes are reported as findings by a custom-goal check on an already set up server. |
| twr-097 | P1 | Closed: test driver | The live-run harness, outside this repository. |
| twr-8zp5b | P1 | Closed: test driver | Rows missing from a retired live check. |
| twr-alich | P1 | Closed: test driver | A phone lane driver's tap path. |
| twr-auw | P1 | Closed: test driver | A live check's cleanup tool. |
| twr-fd3nz | P1 | Closed: old review packet | A packet self-check's file-mode check. |
| twr-gv05z | P1 | Closed: test driver | A lane driver's download binding. |
| twr-hmdmt | P1 | Closed: test driver | A lane driver's close-out key proof. |
| twr-jp0xf | P1 | Closed: old review packet | Review-round file paths. |
| twr-k0jhy | P1 | Closed: test driver | A smoke driver's reload guard. |
| twr-m8yfi | P1 | Closed: old review packet | A packet runbook's re-pin step. |
| twr-mkri1 | P1 | Closed: test driver | A repeat-order proof's timing window. |
| twr-ow90b | P1 | Closed: old review packet | A packet self-check's file-mode check (second packet). |
| twr-qgsn7 | P1 | Closed: test driver | A repeat-order proof's browser timestamp. |
| twr-vhesp | P1 | Closed: test driver | Deferred tests of an old purchase packet. |
| twr-7cv7b | P1 | Closed: licence confirmed | The project owner confirmed that the pinned specification is offered under MIT or Apache-2.0. See [LICENSE-SPEC.md](../LICENSE-SPEC.md) for both texts. |
| twr-b37r6 | P1 | Closed: not affected | No secret reaches the code `RUSTSEC-2026-0387` fixed in `crypto-bigint`. Checked in the source and in the built relay binaries and web module (`SECURITY.md`, “Dependencies”). |
| twr-xtpg4 | P1 | Closed: private reporting enabled | Use the repository's private vulnerability reporting form. See [SECURITY.md](../SECURITY.md#reporting-a-problem) for what to include. |
| twr-86ofq | P1 | Fixed | Served builds from the `d4de080` pin include `wss://relay.farseed.galtland.io/` and identify Galtland in the trust display. The relay has served since 2026-12-24. The page reports when it cannot reach the relay, offers no purchase for it, and lets users choose their own relay. |
| twr-a9j8z | P1 | Accepted for local verification only | The session-end and spend checker replays seven offline test histories. The release gate does not yet record a complete session history for it to replay. |
| twr-oqhad | P0 | Fixed after 1.0.0 | 1.0.0 removed device lines with no check that a usable line was left. A removal now refuses to leave no line that lets the session's key sign in and run a step, read the way `sshd` reads it. A line that is too long for an `sshd` before OpenSSH 7.8, or has `permitlisten`, which that one does not know, does not count, and nothing is removed from a file with a zero byte. A key counts only as `ssh-keygen` writes it, because versions differ on other spellings. |
| twr-ujwk0 | P1 | Fixed after 1.0.0 | A rotation switches to the new key once it signs in, and keeps the old one until its lines are gone. If the server loses the new key's line in between, **Rotate this device's key** signs in with the old key on the pinned server, puts the new line back, and goes on once the new key signs in again. It changes nothing while another line in `authorized_keys` still names the new key, such as one that was restricted, or while a tag on either key's line names another key: the page says so, and that line is fixed by hand first. In 1.0.0, and where the server lost both lines, add this device's line by hand. |
| twr-et54v | P1 | Fixed after 1.0.0 | A device-key edit that the server does not confirm is shown as "may have been made" and never sent again. If the vault locks before the answer, **Devices** says so at that server after the unlock, until its key list is read; for an added device, at every paired server. Reloading the page loses that note; **Show devices** always reads the server's list as it is. |
| twr-1bq4h | P1 | Accepted, with the limit stated | `pair-machine.sh --authorize` appends to `authorized_keys` in place, so a write that fails part way (a full disk) can leave a partial line. Limit: a partial line that keeps the whole key but loses part of its comment can still let that key sign in. After a failed pairing write, inspect `authorized_keys`, remove any partial line by hand and run the pairing again. A file whose last line has no line end is replaced by a copy, so a change that a program without the shared lock makes at that moment can be lost. |
| twr-mby4n | P1 | Fixed after 1.0.0 | **Revoke** acts on its own server and removes only the Farseed lines shown there under that label. A line whose tag names another key has no **Revoke**; where such a line has the same label and holds the same key as one to be removed, the server refuses the whole edit and the page says why. The last sign-in shown is that of the key on the line. "Removed" covers the lines shown: an untagged copy of the key, or a line under another label, still lets it in. |
| twr-7wmca | P1 | Fixed | Records written after 1.0.0, paid pass purchases included, are journal format 6, so 1.0.0 refuses such a vault with "This vault was saved by a newer version of Farseed" and leaves it unchanged (`docs/upgrade.md`). |
| twr-3gwlr | P1 | Accepted for local verification only | The fixed-locator rental uses a direct paid pass. Restore of publisher locators must validate and merge their retained announcements, preserve them on re-export, and block relay contact in a fixed build. |
| twr-cyb27 | P1 | Fixed | The fixed-locator rental uses the compiled canonical address. The page puts a typed paid relay address in the same standard form before it is used. No released build recorded one in another form; Restore would refuse such a record instead of keeping it (`twr-0rmu5`, P2). |
| twr-2hvp0 | P1 | Fixed | A server paid for on a relay pass is still registered with that relay after an order through another relay. While the page is visible and unlocked, it asks again until the relay confirms, and pays and orders nothing for that. |
| twr-v0aaq | P1 | Fixed | A release-gate driver, not the shipped page. The full browser tracer now attaches only to a worker of the document it is testing, and asks again when the page retires one first. Its refusal case checks what the app does: the refused worker is retired, Unlock is offered again, the stored bytes are unchanged and no relay is contacted. |
| twr-x1z6d | P1 | Fixed | Pairing an existing server no longer asks who will use it. Like setup and rentals, it journals the conservative multi-tenant class as the default rather than as your answer (`ARC-36a`), and Farseed asks only if later work needs a key that such a server cannot hold. An answer already saved is kept. |
| twr-lqsqr | P1 | Fixed | Both cards and the summary show only what the vault recorded: an open rollback, an interruption or the last result, in journal order. Later work other than key renewal supersedes only verified results. Failures and missing versions remain visible during retries and interruptions. Partial, incomplete and unknown results warn until replaced or marked as handled on a fresh view with no open step, listing in progress or required, or interruption. This browser keeps the mark per vault, server and result, with the attempt time on the restore point card. New results and marks require new health readings; a reading taken since then survives a reload. Approval needs a connection. Older queued steps retain ordinary release and Cancel; if the server refuses one, the rollback does not run and it leaves the queue without a notice (twr-izoyx, P2). A refusal after the safety point was saved can push an earlier Undo point off the list of the 12 newest (twr-p898o, P2). Once the vault holds a rollback open, its approval window closes and the cards follow it. An attempt that was refused, did not run or got no answer before that is told in the window until it is closed, and leaves the cards, the mark and an eligible Undo as they were. If a rollback that is followed on the cards ends without running, a window says so once its server is on screen and no other window is open. A lock or reload closes the window; the vault keeps open steps and recorded results. An open rollback says why its last check failed. If later guided work needs a rollback, the one-tap card offers that work's own restore point with the warning beside it. A view that is behind the journal keeps the recorded result on the cards, and the server status waits for a fresh one. Changes wait for a required listing. While a purchase is open or work is running, the server status names that instead; both cards keep the warning, and the status shows it again afterwards. Undo needs a current verified or partial result and a listed, verified safety point. |
| twr-7yzlb | P1 | Fixed | After an interruption the page checks saved work before it goes on. It now says so on every screen; before, only the setup screen did, so the AI connection screen waited without a reason. |
| twr-3opwk | P1 | Fixed | When you come back to the AI connection or chat screen, it now names the server with an open work session, says whether the work is running, paused, waiting for you or ended, gives the reason its setup screen gives, and opens that screen. With several sessions it shows the one that needs you and counts the others. Work cut off by an ended or expired session stays named until you stop that task or start new work there. |
| twr-pmlqk | P1 | Fixed | Work that stopped because the AI credit ran out now says so and has **Add AI credit** as its main button. After the payment the page returns to the work and it goes on. |
| twr-72t4w | P1 | Fixed | The Standard AI Bundle is set up by fixed steps that Farseed carries, on Ubuntu, Debian and Arch Linux, instead of by the AI from a list of recipes. A failed step names itself and waits for you: try again, or let the AI look at that one step. A setup an AI left unfinished can be finished on the same server ([standard setup](standard-setup.md)). |
| twr-4bcvo | P1 | Fixed | The standard setup needs no AI credit. The page no longer estimates or recommends an amount for a setup, since no measured figure held. |
| twr-n86fk | P1 | Fixed | A tool the server cannot run is reported as "not supported on this server" with the reason, such as Antigravity without the `pclmulqdq` processor instruction, and the other tools are delivered. |
| twr-5x79j | P1 | Fixed | A restore point is saved while a tool is running and writing in its folder. A file that changes is saved as it was read, and one that is removed may be missing. A copy during which a file got shorter is made again, three times at most, and refused after that. Before, the whole restore point was refused some of the time. |
| twr-idsmo | P1 | Fixed | A completed rental no longer blocks later purchases when its connection changes. A purchase checks that the server is still the one it handed over by its durable identity, not by comparing its address, relay and host key with the handover. A rental also cannot be paired again now, and one that an earlier build paired again is reached where it was rented. |
| twr-6e463 | P1 | Fixed | A new pruned Bitcoin node checks for 30 GiB free, then starts from Bitcoin peers. A VM verified startup, low-space refusal and existing data preservation. First sync can take many hours or days. Its duration on a small server has yet to be measured. Balance and Lightning readiness require a current chain tip. |
| twr-z789o | P2 | Fixed | New Control center installs use the standard NixOS binary cache and pinned upstream packages. The retired cache and its check are gone. |
| twr-aaphc | P1 | Accepted, with the limit stated | A 1 GiB VM without swap ran out of memory during evaluation. The 2 GiB build timed out compiling the Hermes dashboard. Setup checks for 3,914 MiB usable RAM and 12 GiB free disk. A 4 GiB VM built the system. Limit: switching to it and the interactive setup on a NixOS machine that small are not verified. To be settled before the next release. |
| twr-8ynem | P1 | Accepted for local verification only | Traefik can log the visitor address, request hostname and time when a request misses the relay TCP route and reaches its HTTP fallback. A matched route with the relay down also logs the backend dial failure and time, without a visitor or hostname. Publisher admission requires evidence that the operated ingress and collectors satisfy OPR-5, including unmatched requests on ports 80 and 443. |

One P0 item is open: `twr-t1rrv`, in a provider path Farseed cannot reach.

## Known limits

- **Protection checks exact copies.** Output protection catches exact copies of held values, not
  encoded, partial or transformed copies (`docs/output-protection.md`). App content waits for
  the check before it is shown.
- **Browser repeats.** A dropped HTTP/1.1 connection can make the browser repeat an inference turn
  (own endpoint or credit) or a provider request (renting). One extra turn at most per drop.
- **Built-in credit.** The first screen offers prepaid credit alongside your own endpoint. Its
  limits (`docs/inference-credit.md`):
  - Credit lives only in this browser's vault. If the vault is lost, the credit is lost; the
    12-word phrase does not bring it back, and it cannot be moved to another device.
  - The app cannot refund or withdraw it.
  - Each inference key is capped at 1 USD of credit and 24 hours, and a new one is made after an
    unlock, so one session can use more than 1 USD. Your balance is the overall limit.
  - A dropped connection can repeat a turn as above, and the repeat is billed.
  - An invoice whose status the service never settles blocks a new one, with no way to clear it in
    the app.
  - The balance is what the credit service reports, in US dollars.
- **Renting a server (preview).** Provider-side repeats and renewal as in the table; returned
  provider credit cannot be used from the app. There is no renew or delete in the app: a rented
  server runs until its paid period ends, and Remove only takes it off this browser's list.
- **Control center rebuild.** After a server reboots during a rebuild, Wait can keep waiting for the
  result of a rebuild that has stopped (`twr-m1zi3`).
- **Report size.** Each report grows by about 750 bytes per server ever saved.
- **Third-party advisories.** Eleven advisories from the previous build are resolved by library
  updates. The scan still lists two that need a breaking library version to remove:
  `RUSTSEC-2026-0387` in an older copy of `crypto-bigint`, whose affected code no key reaches, and
  `RUSTSEC-2026-0495` in the SSH agent server of `russh`, which Farseed does not run. See
  `SECURITY.md` for the reasons.
- **Voice.** The release carries no voice files. Without them the app works in text and says that
  voice is unavailable; `docs/install.md` ("Voice") says how to add them.
- **Relay.** The relay sees which client key reaches which server and how many bytes pass; it never
  sees the SSH session's content (`SECURITY.md`).

## Licences

Farseed is MIT or Apache-2.0. The relay binaries and the app carry the notices of the
libraries in them; `docs/install.md` ("Licences") says where for each file.

## Not in 1.0

App stores, Windows, an auto-updater, telemetry, a service worker, packages in distribution
repositories or images in registries, a hosted copy of the app, and a project-run relay.
