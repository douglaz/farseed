# Reproduce the Farseed journey locally

For readers checking the browser journey on x86_64 Linux with Nix. Start with a public clone and the pinned web shell.

```sh
git clone --recurse-submodules https://github.com/douglaz/farseed.git
cd farseed
nix --extra-experimental-features 'nix-command flakes' develop .#web
```

While online, prepare the locked build inputs once with `cargo fetch --locked`. Once the shell and inputs are cached, enter the same shell with `nix develop --offline .#web` and run with the network disconnected.

```sh
scripts/reproduce-local.sh
```

The command starts and ends with `SYNTHETIC: provider, invoice, payment, model and identities`. It prints `PASS` or `FAIL` for A, B, C and the overall result. A failure returns a nonzero exit status. Each case opens its own browser store.

| Scenario | What you should see |
| --- | --- |
| A | A fresh store creates a provider account from the local settings. One approved order produces one invoice. A simulated payment unlocks setup through the local relay and SSH server. The task card shows `Delivered (service and TCP checks only)` for the purchased fixture machine. |
| B | The command case reopens the store and collects the original job without launching it again. In a separate request case, freezing and waking leaves a cut-off model request paused until one explicit Resume sends it once. |
| C | The fake provider issues one invoice, sends the response headers and part of the body, then drops the connection. The page reports an unknown outcome. Reopening reconciles through payment history without another order or invoice in this fixture. |

The provider, invoice, payment, model and identities are synthetic. The SSH server and relay run locally, and the setup command writes mock service status and a listener record. The results cover the browser flow with these fixtures only. Real provider behavior, settled payments and real model responses require their own evidence. The web job covers the served bundle's policy and network behavior. See the README's [local checks](internals/README.md#building-and-checking-it-locally).

The fixture drivers inject worker instrumentation, the banner and the synthetic payment control. They tell the page its local link remains available in a loopback-only namespace and prevent browser name resolution and proxy traffic from reaching external hosts. The reopen driver also relaxes the page policy.

The SSH fixture accepts only the harness's complete job wrappers for the commands below. It runs them without elevation in the temporary machine directory and maps their job and boot paths into it. The wrappers use Linux process metadata for job liveness. Fixture shims replace `ss` and `systemctl`.

```sh
printf '%s\n' active > active &&
printf '%s\n' enabled > enabled &&
printf '%s\n' 'tcp LISTEN 0 128 127.0.0.1:8080 *:*' > listeners
ss -H -n -l -t -u
systemctl is-active -- 'fixture-service'.service
systemctl is-enabled -- 'fixture-service'.service
while [ ! -f continue ]; do sleep 0.1; done; printf installed
```

The purchase fixture also runs the page's restore point listing and save, for the bundle's own tools only. The save reads and writes a home inside the temporary machine directory, never yours. A rollback or a clean-up is refused.

Use `scripts/reproduce-local.sh serve` to open the same purchase fixture page manually. The command prints its address, local settings, ports and two public-key pins. Open the address with the browser from the dev shell in a fresh profile and pass both pins as `--ignore-certificate-errors-spki-list=<page-pin>,<relay-pin>`. Name the machine `machine-a` to match the scripted model, and use the printed synthetic inference key. Press **Mark synthetic invoice paid** on the fixture page once the invoice appears. Setup then asks for a restore point: agree to the copy, press **Save restore point** and **Save and continue**, and Start appears.

Press Ctrl-C to stop either mode. The command closes its listeners and removes the temporary stores and profiles it owns. If you opened `serve` in your own browser, you can clear its fixture site data there. Build artifacts remain in `target/` and `dist/tracer/` for subsequent runs.

### The AI gate and the voice

A new vault opens on the AI gate: one card with two ways to turn on an AI, **Prepaid AI credit** or **Use my own AI**, a note on who pays, and two links, **I already have a server** (pairing and free health, no AI, no payment) and **Step-by-step screens**. A vault with saved servers and no AI opens on Home, with **Talk to the AI** one tap away. A vault holding AI credit opens on the conversation. With `serve --credit`, choose prepaid credit, get the invoice and press **Mark synthetic credit invoice paid**; the AI's first question appears once the balance is read. For your own AI, the endpoint must be `https://`; a local model needs an HTTPS proxy such as `tailscale serve https / http://127.0.0.1:11434`.

The voice is local and loads on a tap. **Listen** loads speech output, and the microphone is
available once an AI is active. [Prepare the pinned voice files](../voice/README.md) and serve
`dist/voice/` at `/voice/`. The lab check is `node scripts/check-v1-voice.mjs`.

### Serve options

`serve` takes these options, as `--name value` or `--name=value`. The default command takes none. An unknown, repeated or malformed option, or a missing value, is refused with exit status 2 before anything is built or started.

| Option | Effect |
| --- | --- |
| `--machine-ssh HOST:PORT` | The purchased machine is a separate SSH server on this computer, `127.0.0.1:PORT` or `[::1]:PORT` only. The relay maps the machine's address, `192.0.2.10:22`, to it and refuses every other destination. The fixture's own SSH server stops listening, so a command can never fall back to this computer. |
| `--machine-host-key "ssh-ed25519 <base64>"` | Required with `--machine-ssh`. The fake provider publishes this host key, with its SHA-256 fingerprint computed from the key bytes, instead of the fixture's pinned key. The page pins only Ed25519 host keys, so other types are refused. Give the type and the key only, without a comment. After any build and before anything starts, the key is also checked with the page's own host-key rule; a key the page would refuse stops serve with exit status 2. |
| `--machine-user NAME` | With `--machine-ssh` only: the image's default user that the fake provider reports, `arch` unless set. The page's own user-name rule applies. |
| `--authorized-key-out FILE` | When the page registers its SSH public key with the fake provider, the public key is also written to FILE as one `ssh-ed25519 <base64>` line, mode 0644, replacing the file in one rename. Anything but one Ed25519 public key is refused. The folder must exist. Nothing else changes. |
| `--credit` | Start a stand-in credit service on its own loopback port and point the page's credit origin at it (test build only). The page can create its credit account, request a top-up invoice, read the invoice status and balance, mint, list and delete keys. Model requests made with a key it minted reach the stand-in model until the key is deleted; a deleted key gets 401. A credit invoice is settled only by its own control, described below, never by **Mark synthetic invoice paid**. |
| `--custom-offer` | The fake provider offers custom sizes in the shape the public provider's catalogue uses: offer 7, monthly, in a Dublin region, with its CPU, memory, disk, transfer and network ranges, and offer 9, the same but hourly, which the page refuses. Any size inside offer 7 is priced and can be ordered once. The price is in EUR cents per month: 200 per CPU, 150 per GiB of memory, and 4 per GiB of SSD or 1 per GiB of HDD, each GiB term rounded up. The first-period Lightning quote converts it at 10,000 millisats per EUR cent, with no tax or processing fee, for 2,678,400 seconds. The page records that quote and asks for its review before the invoice. |
| `--extra-page-origin ORIGIN` | The fake provider also answers requests from this page origin, so a page served elsewhere on this computer can use it. Give it as the browser sends it: `http://` or `https://`, then `127.0.0.1`, `[::1]` or `localhost`, then a port other than the scheme's default, for example `https://127.0.0.1:8443`. The credit stand-in and the controls still answer only the printed page address. |
| `--no-build` | Skip the build when its outputs are current, or stop with `FAIL --no-build: <reason>` and exit status 1. After its build, `serve` records the tracer's source identity and the SHA-256 of the tracer and of every file in `dist/tracer/`, in the Cargo target folder (`target/reproduce-local-serve.json` by default). Current means that record exists, the tracer reports that it was compiled from the source set now in the checkout (Git's tracked and new files, the specification's included), and the tracer and `dist/tracer/` are byte for byte the recorded ones. Run `serve` once without `--no-build` first. |
| `--live-www` | Read the page, worker and assets from `www/` on every request with `Cache-Control: no-store`. Reload the browser after editing. The compiled package comes from `dist/tracer/pkg/`. Run `serve` once to build and record the outputs, then use `serve --live-www --no-build` to reuse the package through edits under `www/`. Changes to build inputs outside `www/` or to the recorded tracer or package require a new build. |

The serve output names each option in force on its `Serve options` line and says where commands run. On Ctrl-C it reports the connections and commands the fixture's own SSH server received and the addresses the relay dialled. For example, with a disposable machine whose SSH server is forwarded to port 2222:

```sh
scripts/reproduce-local.sh serve --no-build --machine-ssh 127.0.0.1:2222 \
  --machine-host-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl" \
  --machine-user arch --authorized-key-out /tmp/machine-key.pub
```

### Disposable Docker lab

In the pinned web shell on Linux with local Docker and OpenSSH installed, run:

```sh
scripts/dev-lab.sh start
```

The first start downloads free public packages for the local image. Open the printed browser command in a terminal and name the machine `machine-a`. Approve the local order, mark its synthetic invoice paid, and use the separate credit control for a synthetic top-up. Ask to install `demo-harness`. The page registers its SSH public key automatically and verifies the service and TCP listener on the container. All charges in this lab are simulated.

`start`, `smoke` and `prepare` take `--distro debian`, `ubuntu` or `arch`, with `debian` as the default. All three images share the same cached base layers. Each has its distribution's `/etc/os-release`, login files and package manager, and the package manager is an offline stand-in that knows only the bundle's prerequisites. `prepare` builds an image when it is missing and prints its tag.

Use `start --no-build --live-www` after the first build to reload UI edits. The runner prints its container name. In another terminal, use it to run:

```sh
scripts/dev-lab.sh fault CONTAINER break-config
scripts/dev-lab.sh fault CONTAINER break-service
scripts/dev-lab.sh fault CONTAINER status
scripts/dev-lab.sh fault CONTAINER restore-check
scripts/dev-lab.sh fault CONTAINER break-binary codex
scripts/dev-lab.sh fault CONTAINER wipe-config hermes
```

A fault applies to the demo service unless you name `hermes`, `openclaw` or `t3code`. `break-binary` removes the command of any bundle tool and `wipe-config` removes its settings, and `restore-check` and `status` also take any of them.

Inside the lab, `farseed-lab-install TOOL...` stands in for the official installers. It keeps user settings, copies an existing file to `FILE.bak-YYYYMMDDTHHMMSSZ` before changing it, and rolls back an update that fails its check. `--repair` fixes only what is broken, from the newest valid backup. `--backup` copies every tool's settings to a new `~/.farseed/backups/YYYYMMDDTHHMMSSZ` that only the login user can read, `--backups` lists them, and `--restore NAME` (or `latest`) puts them back. A restore first copies the settings it replaces to `YYYYMMDDTHHMMSSZ-before-restore` and rolls a tool back if its check fails.

Ctrl-C stops the fixture and removes its container. Once the image and pinned web dependencies are cached, `scripts/dev-lab.sh smoke` verifies the SSH pin, key handoff, privileged command, browser delivery through the local relay, both faults, recovery and teardown with loopback traffic.

### Pair a machine and return for maintenance

From the AI gate, **I already have a server** goes straight to **Connect your server**; from Home it is **Connect an existing machine**. Copy the pairing command and run it as the login Farseed will use, from the server's trusted console or a verified SSH connection. The command downloads `scripts/pair-machine.sh` at the commit the page names, checks its SHA-256 (shown under **What the command runs**) and stops before running anything if a byte differs. The script needs POSIX `sh` and `flock` (util-linux), no Python, and refuses an `authorized_keys` that is not a regular file, such as a symbolic link: it adds this phone's tagged key to the login's `authorized_keys`, leaves every other line byte for byte, and prints a `farseed-pair-v2:` code that also says whether the key was added and whether passwordless sudo works. Paste it into **Paste pairing code**; the page moves on by itself, and older `farseed-pair-v1:` codes still work once you choose the access. Confirm the address, login and Ed25519 fingerprint, then **Connect server** signs in once and reads the server's health before anything is saved, so a server that would fail is never saved. The server's page then shows its live health card with **Install the Standard AI Bundle**; an AI is asked for only when you choose that. If the machine is reached through a different address or SSH port, add `--host` or `--port`. Use `--host-key` for a configured Ed25519 public key at a different path.

If a connection fails, the page names what happened, the likely cause and one next step, with **Copy details** for help. **Check the server** gives a read-only command (`pair-machine.sh --check`) that prints a pass or fail line per part and a `farseed-diag-v1:` line without secrets; paste it on the same screen to see the cause. Every failure and its next step is listed in [Troubleshooting](docs/troubleshooting.md).

The **Your relay** field holds the deployment's relay. With a relay you run, open **Relay access for this phone** and add the entry it shows to the relay's configuration. A machine behind home Wi-Fi or NAT needs no public IP. Set up a relay you run yourself with [Self-host the relay](docs/open-relay.md) and the templates in [`packaging/relay/`](packaging/relay/), then choose **Behind home Wi-Fi / NAT** on the pairing screen: the command gains `--relay wss://…/ --target home-lab:22` and also prints the `farseed-relay agent` command to keep running on that machine. When a connection fails, the page says which part is offline and what to do next.

Use **Show public keys** to get the machine's SSH line and add it to the login's `authorized_keys`. After setup, end the work session. Open the machine in **Your machines** to check health, diagnose and repair, or manage tools. Its earlier tasks stay in the vault.

With several machines, each card in **Your machines** shows the machine's health, its verified tools and default assistant, whether it is reached directly or through a relay, and any work that is running or paused. Each machine keeps its own selected goal and open sections while you switch between them.

**Settings backups** on a machine's page copies the AI tools' settings to `~/.farseed/backups/` on that machine, and restores them after you approve the exact backup. A backup stays on the machine and its contents are never shown in the page.

**Remove server from list**, under **Settings & technical details**, hides a machine on this phone only. Before you confirm, it lists what is left for you to clean up: the `farseed-relay agent` service and its `[[agent]]` entry on your relay, the phone's line in `authorized_keys`, and any AI key to revoke. Nothing on the machine is changed, and **Removed servers** in **Vault settings** brings it back.

`node scripts/check-m5-bundle.mjs` pairs the disposable Docker machine through a local `farseed-relay` and its reverse connector (see [Self-host the relay](docs/open-relay.md)), installs the Standard AI Bundle as offline probes, checks each tool's status on the machine page, breaks and repairs Hermes twice and confirms a wrong host-key pin is refused. `node scripts/check-m5-flows.mjs` walks the page's screens offline in both themes at phone size and fails on errors, overflow, low contrast, competing primary actions or dead ends.

`node scripts/check-m6-distros.mjs` runs disposable Debian, Ubuntu and Arch machines behind one relay. On each it installs the bundle over existing user settings, checks backups, re-runs and rollback, breaks settings, services and binaries, and confirms that a health check withdraws only the broken tools and that an approved repair restores them. It also fails one lab on purpose to check the teardown. It takes about six minutes.

`node scripts/check-m7-relay-ops.mjs` pairs a disposable home server behind NAT through a local relay. It stops the connector and then the relay, checks that the page names each with its next step, restarts the relay in the middle of a setup and after an outage, and confirms that the connector and the page return and finish verified work.

`node scripts/check-m8-day2-fleet.mjs` pairs two disposable servers, one of them behind NAT, through one local relay. It checks that each card and machine page keeps its own status, tools and open sections, takes a settings backup, wipes settings and restores them after approval, shows the recovery phrase again, locks and reloads, and removes a server from the list and restores it. It first walks the same screens offline in both themes.

`node scripts/check-m9-release.mjs` is the release dry run. It runs `scripts/preflight-release.sh`, serves the real `dist/served` bundle from a loopback host with the headers a public host must send, and opens it at phone size in both themes: the home-screen manifest and both icons load, no Service Worker is registered, a new vault survives a reload, and no request leaves the page's origin. It also checks that a host or bundle breaking any one release rule is refused. Publishing is a separate, owner-approved step: see the [release runbook](docs/release-runbook.md).

`node scripts/check-m10-restore.mjs` is the lost-phone drill. It pairs a disposable server through a local relay and gives it its tools, re-enters the recovery phrase with a typo and then in capitals, exports the server list, recovers from a wrong passphrase without a reload, starts the vault over in two presses, and checks that a mismatched phrase or an edited list is refused with nothing written. It then restores the vault from the twelve words and the list and checks the server's tools live on its original host-key pin and SSH key. It first walks the recovery, retry and purchase-exit screens offline in both themes at 390x844, and every screen at 360x740.

`node scripts/check-m11-health-rollback.mjs` is the health and rollback drill, on disposable Debian, Ubuntu and Arch servers behind one local relay. It checks that Home shows each server's load, memory, disk and services from fixed read-only commands, with no task, no session, no credit and no model request; that a wrong host key is refused, an old reading is greyed, a stopped service turns only its own server to Needs attention with a log that can be read and copied, and a switched-off server is Unreachable. It measures the routine report with four and with eight saved servers. It then installs the bundle, each time after its required restore point, lets Manage tools save another one first, breaks the settings and removes a binary, and rolls back in one tap to byte-identical files and a running service; undoes that; is refused a save on a full disk; prunes seven points to five; and cuts the connection in the middle of a rollback, which is read back from its recorded job and never sent twice.

`node scripts/check-m12-devices-offline.mjs` is the devices and offline drill, with two browser profiles and two disposable servers behind one local relay. It installs the bundle on one server as the measure, then on the other: an approval tapped offline waits under the offline banner with Cancel and is sent once when the network returns; the server freezes in the middle of a command, the page drops the silent link after about 45 seconds, the network is cut, and when it returns the task is read again at once and finishes with one job record per command and the same number of model requests. It then gives a server a new host key, which is refused with no way to trust it until a fresh pairing code re-pairs it side by side; rotates the first profile's key on the other server; has the second profile ask for access with a `farseed-access-v1:` code that the first adds on both servers; and revokes it, at once on one server and on the other once its connector is back, where a key enrolled under the same label after the listing stays and the result names it. A revocation whose shown keys include a line with a tag naming another key removes none of them. A line added after the listing that holds another key under the shown key's tag stays when the shown key's line goes, and the result names it by the key it holds and the key its tag names. Lines in `authorized_keys` without a Farseed tag stay byte-identical throughout.

`node scripts/check-m3-day2.mjs` pairs the disposable Docker machine, delivers its demo service, breaks the port configuration, and approves and verifies a repair. It runs a fresh health check and checks container cleanup. The lab simulates charges and uses 0 sat.

### Keep a way back to your servers

Your 12 recovery words back up the keys for your servers. They do not say which servers you have. **Vault settings** on the home screen has **Export server list**: it shows a code starting with `farseed-servers-v1:` and the servers it names. The code holds each server's address, login and host-key fingerprint, and no key, word or passphrase. Keep it where you would look after losing the phone. The home screen asks for a new export when you add a server.

On a new phone, or after **Forgot passphrase?** and **Start over on this phone**, choose **Restore from recovery phrase** on the first screen. Enter the 12 words, paste the server list and choose a new passphrase. Capitals and extra spaces in the words do not matter. A phrase and a list from different vaults, or a list that was edited, are refused and nothing is saved. The restored servers show **Restored · not yet checked** until you run a health check on them.

A restore brings back the servers on the list and nothing else. AI credit, the provider account and past tasks stay only in the original browser, and a restored vault cannot add a new server yet. A server you rented through Farseed comes back listed but is not contacted until its provider confirms its host keys, which needs the account that rented it ([details](provisioning.md)). A recovery phrase with no server list restores nothing.

A wrong passphrase on the unlock screen says so and lets you try again; nothing is erased. The passphrase cannot be reset: **Forgot passphrase?** explains this and erases the local vault only after a second press on **Erase local vault**.

### More than one device, new keys and going offline

**Vault settings** has **Devices**. **Show devices on my servers** reads each server's `authorized_keys` and lists the lines Farseed added, each tagged `# farseed:<device>:<fingerprint>`. This device's own line has no Revoke button. Lines without a tag are counted and never changed.

To add a second phone or laptop, export the server list on the first device. On the new device, open **Request access from an existing device**, paste the list, compare the fingerprints, save the servers, name the device and copy the `farseed-access-v1:` code it makes. On the first device, paste that code under **Add a device**, check the servers and keys it names and approve. Each server gets one tagged line for the new device. If the new device has a relay key of its own, the page shows the `[[client]]` entry your relay operator adds, with the `farseed-relay check-config` command to check it; if both devices use the deployment's relay key, it says the relay needs no change. **Revoke** acts on one server: it removes the keys shown under that device on that server's row, and leaves the device's lines on every other server alone, so revoke it from each server's row. Nothing waits for a server that is offline: the page says nothing was removed there, and you revoke the device again once the server answers. A removal that version 1.0.0 saved for later no longer runs by itself; the server's entry shows it until a revocation there succeeds, or until **Show devices on my servers** reads that server and finds no line under the device, which clears it without an edit.

On a server's page, **Access & keys** has **Rotate this device's key**: the new key is added and must sign in before the old key's lines are removed. If the server loses the new line before the old one is removed, pressing the button again signs in with the old key, puts the new line back and finishes. It does not while another line in `authorized_keys` still names the new key, such as one someone restricted. A rotation removes lines by the key they hold, never by their tag. No edit removes the key that signed in, a line whose tag names another key, or the last line that lets that key sign in, read the way `sshd` reads it, so a line with an option such as `from=` or `command=` does not count. A rotation starts only if no line holding the current key has a tag naming another key. Each step locks `~/.ssh`, and the pairing script takes the same lock. If a Farseed tag names another key than the one on its line, nothing is removed and the page asks you to fix that line by hand. An edit keeps the file's owner and mode. If the server's answer to an edit is lost, the edit is never sent again: the page says it may have happened and shows the key list read once afterwards. If a server answers with a different host key, nothing is sent and there is no button that trusts the new key. After a reinstall, paste a fresh pairing code under **Re-pair this server**, compare the saved and new fingerprints, and confirm. The server keeps its name and history.
These device-key steps use Python 3.9 or later on the server.

While the phone is offline, a banner says so. An approval or a restore-point step you tap is held, with Cancel, and sent once when the network returns. If a server stops answering in the middle of a command, the page drops the link after 45 seconds of silence and reads the command's record when it can. It never runs the command again.

### Tailnet proxy support

`scripts/dev-lab.sh start` and `scripts/reproduce-local.sh serve` accept `--public-page-origin`, `--public-provider-origin`, and `--public-relay-url`. Supply canonical HTTPS origins for the page and provider and a WSS base URL ending in `/` for the relay. The page and provider use distinct origins. Map them to the printed local listeners with a reverse proxy, preserving the provider's request path and query. For a relay base path, the proxy can forward it or strip it. When enabled, the credit stand-in also uses the advertised provider origin.

The fixture listeners bind to loopback. Configure the proxy separately within your Tailnet. These options are for the disposable fixture.

### Credit and custom offer

With `--credit`, the `Fixture listeners` line also names the credit stand-in as `credit`, and serve prints:

```text
Credit stand-in https://127.0.0.1:<port>; the page's credit origin is set to it. Model requests with a key it mints go to the stand-in model at https://127.0.0.1:<provider-port>/inference
Credit settlement control POST https://127.0.0.1:<page-port>/fixture-credit-payment, or the page's "Mark synthetic credit invoice paid" button; it settles the newest unpaid credit invoice at 0.001 USD per sat
```

To settle a credit invoice, press **Mark synthetic credit invoice paid** on the fixture page, or send `POST /fixture-credit-payment` to the printed page address with the page's own `Origin`, under the same access rule as the model script control. It marks the newest credit invoice that is unpaid and unexpired as paid in full, adds 0.001 USD of credit per sat to the balance, and answers 200 with `{"invoice_id": ..., "amount_sat": ..., "balance_usd": ...}`. With no such invoice it answers 409; a missing or different `Origin` gets 403. A credit invoice stays payable for 15 minutes; after that its status reads `Expired`. The page notices the payment at its next status read, or at once when you press its **Check now** button.

Serve logs each credit account, invoice, settlement, key mint and deletion, and each model request made with a minted key. On Ctrl-C it adds one line, `Fixture credit on this computer {...}`, with the counts of accounts, invoices, settlements, keys minted and deleted, the balance and the model requests per key.

The stand-in imitates only these exchanges. Every account it creates has the same synthetic identity and shares one balance until serve stops. It does not meter usage or enforce a key's limit, a balance never goes down, keys never expire on their own, the invoice text is not a real Lightning invoice, and the conversion rate is fixed. The custom offer's prices and rate are synthetic too, and its quote never moves between reads.

With `--custom-offer`, serve prints `Custom offer: 7 (main_2026_2, Dublin, per month), ...` and logs the order with its size, its monthly price and its quote in millisats.

### Model script

Until a script is set, the stand-in model gives its fixed replies. To set the replies for the next session, send `POST /fixture-model-script` to the printed page address with `Content-Type: application/json`. The control has the same access rule as the synthetic payment control: it listens on loopback only, the client must trust only the printed page certificate pin, and the request must carry the page's own `Origin`. A missing or different `Origin` gets 403.

```json
{"version": 1, "replies": [
  {"tool": "propose_declaration"},
  {"tool": "exec", "command": "systemctl enable --now example.service"},
  {"tool": "done"}
]}
```

- `version` is 1. `replies` lists 1 to 32 replies, at most 65536 bytes in all. Every string must be well-formed Unicode. Any other field is refused with 400 and the reason.
- `propose_declaration` proposes the fixture's declaration, or the JSON object given as `declaration`.
- `exec` asks for one command on `machine-a`. The command is a nonblank string without NUL that the page can launch: the page's own size limit for its complete job wrapper with `sudo -n` is checked.
- `done` reports the goal complete. The page then runs its own verification, which alone decides delivery.

Each reply is given once, in order, whatever tools the page offers, and every reply names `machine-a`. When the script runs out, the stand-in model answers 409 with `the fixture model script is exhausted; set a new script for the next session`. The page shows this as a refused model request, and the serve output logs it. A new `POST` replaces the script and starts again from its first reply. A successful `POST` returns `{"accepted": <replies>}`. The fixture only serves these replies; it never runs anything from them.

Without `--machine-ssh`, commands run on this computer in the restricted SSH server, so a script may contain only the commands that server already runs. Each `exec` command is placed in the complete job wrapper the page would send and compared whole, as the server compares every command it receives. A script with any other command is refused with 400 before anything runs.

## Real demonstration
