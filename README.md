# Farseed

Your own Linux server, run from your phone. Farseed sets it up in fixed, tested steps that need no AI,
and checks and repairs it in the browser. You approve the work before it starts, and your keys stay with
you.

**[Try it live: farseed.galtland.io](https://farseed.galtland.io)**. There is nothing to install and no
Farseed account. Look around for free; you pay only the invoices you choose to pay.

- **Rent a server** with Bitcoin over Lightning (preview), or **connect one you already have** with one
  shell command. Its health shows without any AI.
- Install the standard bundle or tools you choose, diagnose problems, and keep restore points
  for changes made through **Manage tools**.
- Talk to Hermes, Claude Code and Codex on your server in [T3 Code](docs/standard-setup.md) on your
  phone, with no SSH, no terminal and no open port.
- Ask an AI only when you want one: for your own requests, for repairs, or when a setup step fails. Bring
  your own endpoint and key, or buy prepaid credit.

The [1.1.0 release notes](docs/release-notes-1.1.md) list what was tested
and the known limits.

## Two ways to use it

| | The live app | Your own copy |
| --- | --- | --- |
| Best for | Renting a new server | Servers you already have, or full control |
| Relay to your server | The project's [paid relay](docs/paid-relay.md), 5,000 sats for 30 days and up to 4 rented servers | [Your own relay](docs/open-relay.md), free |
| Setup | None | One Linux host, a domain and Docker Compose |

A browser cannot open an SSH connection by itself, so a relay carries it. The project's relay covers only
servers rented in the app. It is best effort, with no uptime or permanence guarantee. To connect a server you
already have, run your own relay; the live app can use it too. Whoever runs a relay can see which key reaches
which server and when, and so can an AI you let work on your relay's host.

You need Android Chrome or a desktop Chromium browser. A server you connect needs SSH, systemd, and
Debian, Ubuntu or Arch.

## Host it yourself

Use the [Docker Compose quick start](QUICKSTART.md) to run the app and relay on one host. Have an
x86-64 Linux host with Docker Compose v2, a domain pointing to it, and ports 80 and 443 reachable
for automatic HTTPS. The guide takes you through the checksummed download, starting the app,
and starting the relay once its configuration has a browser key and server route.

The [install guide](docs/install.md) covers ARM64, Debian, Ubuntu, [Arch](packaging/arch/README.md), macOS relay hosts,
building from source, independent static hosting, your own certificate and optional voice files.
The [Docker guide](packaging/docker/README.md) explains its mounts and settings.

## First run

1. Open the app, tap **Get started**, and add it to your home screen.
2. Create a vault with a passphrase and write down the 12-word recovery phrase.
3. To rent, tap **Set up a new AI server**. To use a server you have, tap
   **Connect a server I already have**. Run the pairing command from a trusted server console, paste
   its code, authorize this browser on your relay, and compare the SSH fingerprint before tapping
   **Connect server**. The live health card appears after sign-in.
4. Start the standard setup, which needs no AI. For other work, choose an AI endpoint or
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
A dropped HTTP/1.1 connection can repeat an inference turn or a rental provider request. A server
rented from LNVPS cannot be extended or deleted in the app; one paid from a prepaid balance can.
macOS hosts the relay or connector. iOS Safari and Firefox still need validation. See [the complete release limits](docs/release-notes-1.1.md#known-limits).

## Documentation

| Topic | Where to read |
| --- | --- |
| Set up and pair | [Quick start](QUICKSTART.md), [install guide](docs/install.md), [troubleshooting](docs/troubleshooting.md) |
| Operate or upgrade the relay | [Relay and reverse connector](docs/open-relay.md), [upgrade guide](docs/upgrade.md) |
| Work and recover | [Standard setup](docs/standard-setup.md), [same-session resume](docs/same-session-resume.md), [output protection](docs/output-protection.md), [control center playbook](templates/control-center/playbook.md) |
| Inference and renting | [Prepaid credit](docs/inference-credit.md), [provisioning](docs/provisioning.md) |
| Releases | [Changelog](CHANGELOG.md), [release notes](docs/release-notes-1.1.md), [release runbook](docs/release-runbook.md) |
| Reproduce and verify | [Local provider lab](docs/local-provider-lab.md). In the repository, see the [local browser journey](docs/reproduce.md), [internals and checks](docs/internals/README.md) and [edit checks](AGENTS.md). |
| Design decisions | [Provider resend](docs/adr/0001-resend-only-to-honouring-provider.md) and [reopening purchases](docs/adr/0002-reopen-continues-first-sends-and-never-repeats-a-paid-send.md). The repository describes specification updates [66762f1](docs/spec-66762f1-uptake.md) and [9086166](docs/spec-9086166-uptake.md). |
| Contribute from the repository | [Product vocabulary](CONTEXT.md), [domain docs](docs/agents/domain.md), [issue tracker](docs/agents/issue-tracker.md), [triage labels](docs/agents/triage-labels.md) |

The build uses the exact pinned revision of [the specification](spec/). Farseed 1.1.0 makes
no specification conformance claim. The [upgrade guide](docs/upgrade.md) describes the data
Farseed keeps across 1.x upgrades and how to replace the relay.

## Licence

Farseed is available under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
The [pinned specification](LICENSE-SPEC.md) is offered on the same terms. Library notices
travel with the relay and app. Optional [voice files](voice/README.md) include eSpeak NG
under GPL-3.0 with its source.
