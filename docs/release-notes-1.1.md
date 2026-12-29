# Farseed 1.1 release notes

Install Farseed `1.1.0` with `docs/install.md`, or open the live app at
[farseed.galtland.io](https://farseed.galtland.io). What changed since 1.0.0 is in
[`CHANGELOG.md`](../CHANGELOG.md).

## Before you upgrade

**Going back to 1.0.0 can stop working once you use 1.1.0.** 1.0.0 refuses a vault that holds a
record in journal format 6 or 7. It says "This vault was saved by a newer version of Farseed" and
"Data was left unchanged". The vault is not damaged: open it with 1.1.0 again.

Before going back to 1.0.0, tap **Show devices** and check that no key removal is still waiting under
any server: 1.0.0 runs it, and can remove a newer device with the same name.

- **Format 7** is written when you use T3 Code: a setup that includes it, connecting it, or giving Hermes an AI key.
- **Format 6** is written by common actions, such as pairing a server, starting a standard
  setup without T3 Code, approving a rental or buying a relay pass.

1.1.0 opens every vault that 1.0.0 wrote. A server list exported by 1.1.0 is refused by 1.0.0.
The [upgrade guide](upgrade.md) has the full list and the order in which to upgrade a relay.

## What 1.1 is

- **Standard setup without AI:** fixed steps that Farseed carries install the Standard AI Bundle on Ubuntu,
  Debian and Arch Linux. It needs no AI connection and no AI credit ([standard setup](standard-setup.md)).
- **T3 Code** is part of that setup and the way to talk to the agents on a server.
- **Preview:** renting a server from the app. The app labels it "Preview"; its limits are below.
- **Relay:** your own, as in 1.0, or for servers rented in the app the project's
  [paid relay](paid-relay.md).

## What has been tested, and what has not

- **Rented server:** one whole rental and standard setup on Ubuntu 26.04 on the live app, with a restore point
  saved and restored there.
- **Standard setup:** every step on fresh Ubuntu 24.04 and Debian 13 test servers. An earlier build ran the whole
  standard setup, then still without T3 Code, in a fresh Arch Linux test container.
- **Control center:** on new NixOS test servers with 2 CPUs and 4 GiB of RAM (`docs/install.md`).
- **Release files:** they install on fresh Debian, Ubuntu and Arch containers, the Arch package builds from the
  source archive, and Docker Compose serves the app and the relay. A browser pairs a server through each.
- **Not yet verified:** an installation by someone else on their own machines, a physical phone through a
  whole setup, a rental on another system than Ubuntu 26.04, and iOS Safari and Firefox.
- **macOS:** a relay or connector host only, built from source. A connector on a Mac reaching a separate
  relay with a publicly signed certificate, and the launchd templates, are not verified.

## Known limits

- **Project relay.** A pass costs 5,000 sats for 30 days and covers up to four servers rented in the app. It does not
  cover a server you already have. The relay is best effort, with no uptime or permanence guarantee.
  Its address is built into the app, with no signed notice when it moves or ends: an older copy of
  the app can then lose access through it. A pass cannot be renewed while a server that you added by hand
  on your own relay is saved: remove it or pair it again first. Whoever runs a relay sees which key reaches which
  server, when, and how many bytes pass, never the content of the SSH session.
- **Renting a server (preview).** The app cannot renew or delete a rented server: it runs until its paid
  period ends, and Remove only takes it off this browser's list. The provider may add tax and a
  processing fee; both are shown before you pay. A repeated request at the provider can create a
  second unpaid invoice. Credit the provider returns cannot be used from the app. A vault that
  entered an existing provider account before 1.0 can renew on the provider's side.
- **A rented server after Restore** normally stays disconnected in the restored vault, because only the account that
  rented it can confirm its host keys. Keep the original vault to keep using it. Pairing it in a new vault
  works only if you can still sign in to the server another way, and needs a relay that reaches it.
- **AI help runs commands without asking before each one.** You approve the work once and the task lists
  every command. Use a model you trust with root on that server.
- **T3 Code** connects through T3's own service. Whoever is signed in to that T3 account controls the server.
- **Built-in credit** lives only in this browser's vault. If the vault is lost, the credit is lost; the
  12-word phrase does not bring it back. The app cannot refund, withdraw or move it. A session's AI key is
  capped at 1 USD and 24 hours, and a session can use more than one. The key you give Hermes is stored on
  that server, is limited to 5 USD per calendar month and does not expire. An invoice whose status the
  service never settles blocks a new one.
- **Browser repeats.** A dropped HTTP/1.1 connection can make the browser send an AI turn or a provider
  request a second time. The repeated turn is billed.
- **Protection checks exact copies.** Output protection catches exact copies of held values, not encoded,
  partial or transformed copies ([output protection](output-protection.md)).
- **Rollback.** A rollback that the server refuses can leave the queue without a notice (`twr-izoyx`), and one refused after its
  safety point was saved can push an earlier Undo off the list of the 12 newest (`twr-p898o`).
- **Control center rebuild.** After a server reboots during a rebuild, Wait can keep waiting for a rebuild that has
  stopped (`twr-m1zi3`).
- **Report size.** Each report grows by about 750 bytes per server ever saved.
- **Third-party advisory.** The scan lists one that needs a breaking library version to remove:
  `RUSTSEC-2026-0387`, in an older copy of `crypto-bigint`. No secret reaches the affected code
  ([security policy](../SECURITY.md#dependencies)).
- **Voice.** The release carries no voice files. Without them the app works in text; `docs/install.md`
  ("Voice") says how to add them.

## Security rulings

Every open P0 and P1 item has a ruling, with its reason, in the
[table of the 1.0 notes](release-notes-1.0.md#security-rulings), which is kept up to date for all of 1.x.
One P0 item is open: `twr-t1rrv`, in a provider path Farseed cannot reach.

## Licences

Farseed is MIT or Apache-2.0. The relay binaries and the app carry the notices of the libraries in
them; `docs/install.md` ("Licences") says where for each file.

## Not in 1.1

App stores, Windows, an auto-updater, telemetry, a service worker, and packages in distribution
repositories or images in registries.
