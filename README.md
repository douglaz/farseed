# Farseed

Farseed sets up, maintains and repairs Linux servers from a phone browser. Describe the work,
review the proposed changes, and approve what runs. Farseed checks the result on the server.
Host the app and use a [paid relay for renting](docs/paid-relay.md) or run your own SSH relay.

- Pair a server you already have with one shell command and check its health without inference.
- Install the standard bundle or tools you choose, diagnose problems, and keep restore points
  for changes made through **Manage tools**.
- Talk to Hermes, Claude Code and Codex on your server in [T3 Code](docs/standard-setup.md) on your
  phone, with no SSH, no terminal and no open port.
- Use your own HTTPS chat completions endpoint and key, or buy prepaid inference credit.
- Try renting a server with Lightning in preview.

The [1.0.0 release notes](docs/release-notes-1.0.md) list the install paths tested in the lab
and the known limits.

## What you need

- Android Chrome or a desktop Chromium browser.
- One Linux server with SSH and systemd to manage, running Debian, Ubuntu or Arch.
- A host for the web app and the relay. The app needs HTTPS and the content policy sent as a
  response header. The relay needs a hostname and a trusted TLS certificate, either directly or
  at a reverse proxy. The project’s paid relay is best effort, with no uptime or permanence guarantee.
  Builds with the publisher's fixed relay locator offer the project relay by default when renting.

## Quickest install

Use the [Docker Compose quick start](QUICKSTART.md) to run the app and relay on one host. Have an
x86-64 Linux host with Docker Compose v2, a domain pointing to it, and ports 80 and 443 reachable
for automatic HTTPS. The guide takes you through the checksummed download, starting the app,
and starting the relay once its configuration has a browser key and server route.

The [install guide](docs/install.md) covers ARM64, Debian, Ubuntu, [Arch](packaging/arch/README.md), macOS relay hosts,
building from source, independent static hosting, your own certificate and optional voice files.
The [Docker guide](packaging/docker/README.md) explains its mounts and settings.

## First run

1. Open your app's HTTPS address and add it to your home screen.
2. Create a vault with a passphrase and write down the 12-word recovery phrase.
3. Tap **I already have a server**. Run the pairing command from a trusted server console, paste
   its code, authorize this browser on the relay, and compare the SSH fingerprint before tapping
   **Connect server**. The live health card appears after sign-in.
4. Start the standard setup, which needs no AI. For other work, choose an inference endpoint or
   prepaid credit and tell Farseed what to install or fix.
   Approve the proposed work. If interrupted, reopen the same vault and resume the saved task.

## Security and limits

Every session is bound to the servers you chose. The browser checks each server's pinned SSH
host key on every connection. The relay sees connection metadata and byte counts. SSH
commands and output are encrypted between the browser worker and the server. Vault keys stay
in the browser, and protection checks for exact copies of held values before output is shown.
Pairings, payments and proposed changes need your approval. Health and verification checks can
run automatically. Use an inference provider you trust with the access granted to the session.
See [the security claim and how to report a vulnerability](SECURITY.md).

Prepaid credit stays in the current browser's vault and cannot be refunded, withdrawn or moved.
A dropped HTTP/1.1 connection can repeat an inference turn or a rental provider request. Renting
has no in-app renewal or cancellation controls. macOS hosts the relay or connector. iOS Safari
and Firefox still need validation. See [the complete release limits](docs/release-notes-1.0.md#known-limits).

## Documentation

| Topic | Where to read |
| --- | --- |
| Set up and pair | [Quick start](QUICKSTART.md), [install guide](docs/install.md), [troubleshooting](docs/troubleshooting.md) |
| Operate or upgrade the relay | [Relay and reverse connector](docs/open-relay.md), [upgrade guide](docs/upgrade.md) |
| Work and recover | [Standard setup](docs/standard-setup.md), [same-session resume](docs/same-session-resume.md), [output protection](docs/output-protection.md), [control center playbook](templates/control-center/playbook.md) |
| Inference and renting | [Prepaid credit](docs/inference-credit.md), [provisioning](docs/provisioning.md) |
| Releases | [Changelog](CHANGELOG.md), [release notes](docs/release-notes-1.0.md), [release runbook](docs/release-runbook.md) |
| Reproduce and verify | [Local provider lab](docs/local-provider-lab.md). In the repository, see the [local browser journey](docs/reproduce.md), [internals and checks](docs/internals/README.md) and [edit checks](AGENTS.md). |
| Design decisions | [Provider resend](docs/adr/0001-resend-only-to-honouring-provider.md) and [reopening purchases](docs/adr/0002-reopen-continues-first-sends-and-never-repeats-a-paid-send.md). The repository describes specification updates [66762f1](docs/spec-66762f1-uptake.md) and [9086166](docs/spec-9086166-uptake.md). |
| Contribute from the repository | [Product vocabulary](CONTEXT.md), [domain docs](docs/agents/domain.md), [issue tracker](docs/agents/issue-tracker.md), [triage labels](docs/agents/triage-labels.md) |

The build uses the exact pinned revision of [the specification](spec/). Farseed 1.0.0 makes
no specification conformance claim. The [upgrade guide](docs/upgrade.md) describes the data
Farseed keeps across 1.x upgrades and how to replace the relay.

## Licence

Farseed is available under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
The [pinned specification](LICENSE-SPEC.md) is offered on the same terms. Library notices
travel with the relay and app. Optional [voice files](voice/README.md) include eSpeak NG
under GPL-3.0 with its source.
