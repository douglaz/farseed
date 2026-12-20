# Farseed

Farseed sets up, runs and repairs Linux servers from a phone browser. You talk to an inference
model, review the proposed changes, and let Farseed run and verify the approved work. Your keys
stay in an encrypted vault inside the browser; your servers stay yours.

It is open source (MIT or Apache-2.0), written in Rust compiled to WebAssembly, and self-hosted:
you serve the app and run the relay that carries its SSH connections.

- **Connect a server you already have** with one POSIX `sh` command, see its live health for free,
  and keep restore points for changes made through Manage tools.
- **Install and maintain tools** (the Standard AI Bundle: Hermes, OpenClaw, Claude Code, Codex,
  Antigravity, or your own choice) and repair what an update or an agent broke.
- **Use your own HTTPS chat completions endpoint** and key, or the built-in prepaid credit.
- **Rent a server** paid by Lightning, in preview (`docs/release-notes-1.0.md`).

Status: release candidate `1.0.0-rc.1`. The project's checks ran on disposable systems in the lab.
See `docs/release-notes-1.0.md` for the tested paths and their limits.

## What you need

- A phone or desktop with **Android Chrome or a desktop Chromium browser**.
- A host for the **relay** with a public name and a valid TLS certificate: Debian, Ubuntu, Arch,
  a Linux Docker host, or macOS (relay and connector only). A phone browser cannot open a raw
  connection to a server, so every setup needs one relay; the project runs none for you.
- A **web origin** for the app: the same Docker host, or any static host that sends the content
  policy as a response header.
- One or more **Linux servers with systemd** to manage (Debian, Ubuntu or Arch).

## Install: three paths

Pick one. `QUICKSTART.md` walks through the Docker setup and first pairing; `docs/install.md` has the
commands for every host. Each path starts in an empty directory with the release's checksums:

```sh
base=https://github.com/douglaz/farseed/releases/download/v1.0.0-rc.1
curl -fLO "$base/SHA256SUMS"
```

### 1. Docker Compose (app and relay together)

On an x86-64 Linux host with Docker and Docker Compose v2, ports 80 and 443 reachable from the
internet, and a domain name pointing at it:

```sh
curl -fLO "$base/{farseed-1.0.0-rc.1.tar.gz,farseed-web-1.0.0-rc.1.tar.gz,farseed-relay-x86_64-linux}"
sha256sum -c SHA256SUMS --ignore-missing
tar xzf farseed-1.0.0-rc.1.tar.gz && mkdir -p farseed-1.0.0-rc.1/dist/release
tar xzf farseed-web-1.0.0-rc.1.tar.gz -C farseed-1.0.0-rc.1/dist
install -m 0755 farseed-relay-x86_64-linux farseed-1.0.0-rc.1/dist/release/
cd farseed-1.0.0-rc.1/packaging/docker
printf 'FARSEED_DOMAIN=farseed.example.org\nFARSEED_TLS=you@example.org\n' > .env
install -m 0644 relay.toml.example relay.toml
docker compose up -d --build app
# Follow QUICKSTART.md to add the phone's key and server route, then start the relay.
```

The app is served at `https://farseed.example.org/` with automatic HTTPS and the content policy as
a header; the relay answers at `wss://farseed.example.org/relay/`. The relay starts only after
`farseed-relay check-config` accepts `relay.toml`; `QUICKSTART.md` walks through the first pairing.
Details: `packaging/docker/README.md`.

### 2. Linux relay from a checksummed binary

On Debian or Ubuntu (systemd), as root:

```sh
curl -fLO "$base/{farseed-relay-x86_64-linux,farseed-relay-install-1.0.0-rc.1.tar.gz}"
sha256sum -c SHA256SUMS --ignore-missing
tar xzf farseed-relay-install-1.0.0-rc.1.tar.gz
sum=$(sed -n 's/  farseed-relay-x86_64-linux$//p' SHA256SUMS)
sh farseed-relay-install-1.0.0-rc.1/install.sh --binary farseed-relay-x86_64-linux --sha256 "$sum"
# edit /etc/farseed-relay/relay.toml, then run the last command again with --start
```

The script checks the checksum before it installs anything, creates `/etc/farseed-relay` at mode
0700, never overwrites an existing `relay.toml`, and starts nothing until `check-config` passes. On
Arch, run `makepkg -si` on the release's `PKGBUILD` and source archive. Serve the app,
`farseed-web-1.0.0-rc.1.tar.gz`, from any static host with the headers in `docs/release-runbook.md`
(templates in `packaging/web/`).

### 3. From source

```sh
git clone --branch v1.0.0-rc.1 --recurse-submodules https://github.com/douglaz/farseed.git && cd farseed
nix --extra-experimental-features 'nix-command flakes' build .#farseed-relay-static
nix --extra-experimental-features 'nix-command flakes' develop .#web --command scripts/build-web.sh served
```

`dist/served/` is the app, with its `SHA256SUMS`; two builds in the pinned shell are
byte-identical. The release's source archive builds without `git`; it leaves out the development
records, lab and checks, which are in the repository.

The full matrix, macOS and the optional voice files included: `docs/install.md`.

## First run

1. Open your app's address on the phone and add it to the home screen.
2. Create a vault with a passphrase and write down the 12-word recovery phrase.
3. Choose your inference: your own HTTPS chat completions endpoint and key, or prepaid credit. Or tap
   "I already have a server" to pair one first, free, with no inference at all.
4. Copy the one-line pairing command onto your server, paste its result back, and confirm the
   server's key fingerprint. Its live health card appears.
5. Tell Farseed what you want installed or fixed, then review and approve the proposed work.

## The security claim

In plain words (`SECURITY.md`, from the specification's `SEC-CLAIM`):

- A session reaches only the servers you bound to it. Every server's SSH host key is pinned and
  checked on each connection; nothing is trusted on first use.
- The worker keeps the vault's keys and credit tokens. It sends authentication credentials to
  their intended endpoints and checks worker output and assembled app content for exact copies
  of held values before the app shows it.
- The relay sees which key reaches which server, when and how many bytes; it never sees inside
  the SSH session.
- Pairing, payments and proposed changes require approval. Health and verification checks can run automatically.
- Farseed does not claim the model is honest: a malicious model owns the server it configures.

## Limits

- **Supported browsers:** Android Chrome and desktop Chromium. iOS Safari and Firefox are not yet
  verified.
- **macOS** is supported as a host for the relay and its connector, not as a server Farseed
  manages. Managed servers are Linux with systemd.
- **Built-in credit** lives only in this browser's vault, cannot be refunded, withdrawn or moved, and a
  dropped connection can spend one extra turn.
- **Self-hosted relay only** at 1.0: there is no project relay, so 1.0 is not yet a one-tap product
  for someone without one.
- **Renting a server is a preview**, and a dropped connection can make the browser repeat a request
  by itself. Every accepted limit, with its tracker item: `docs/release-notes-1.0.md`.
- Output protection matches exact copies, not encoded or transformed ones.

## Upgrading

Every 1.x build opens vaults, pairings and restore points made by an earlier 1.x build. For a
relay: new binary, `check-config`, then restart. The contract and the steps: `docs/upgrade.md`.

## Documentation

| Read | For |
| --- | --- |
| `QUICKSTART.md` | the self-hoster's fifteen-minute path |
| `docs/install.md` | the install matrix: Debian, Ubuntu, Arch, Docker, macOS |
| `docs/upgrade.md` | the 1.x formats and how to upgrade |
| `docs/troubleshooting.md` | plain-English fixes for every pairing and server problem |
| `docs/open-relay.md` | the relay and its reverse connector in depth |
| `docs/release-runbook.md` | publishing a release: dry run, switch-on, rollback |
| `docs/release-notes-1.0.md` | what 1.0 is, every security ruling and known limit |
| `SECURITY.md` | the claim, what a relay sees, how to report a problem |
| `docs/reproduce.md` | reproducing the browser journey with local fixtures (repository only) |
| `docs/internals/README.md` | the harness, its gates and their evidence (repository only) |

The specification Farseed implements is vendored at `spec/` (`douglaz/farseed-spec`), pinned to an
exact commit; the build refuses any other tree. This repository claims no conformance to it.

## Building and checking

Checks per edit and the full gate are in `AGENTS.md`; the toolchain and every check in depth are in
`docs/internals/README.md`. The release dry run builds every artifact and publishes nothing:

```sh
nix --extra-experimental-features 'nix-command flakes' develop .#web --command scripts/preflight-release.sh --dry-run
```

## License

Farseed is MIT or Apache-2.0, at your option (`LICENSE-MIT`, `LICENSE-APACHE`), and so is the
specification in `spec/` (`LICENSE-SPEC.md`). The notices for the
linked libraries travel with the relay and web app (`docs/install.md`, "Licences"). The optional voice files are not
in the release; they include eSpeak NG under GPL-3.0, with its source (`voice/README.md`).
