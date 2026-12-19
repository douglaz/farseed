# Install matrix

Farseed has two parts to host: the **app** (a static directory, `dist/served/`) and the **relay**
(`farseed-relay`, one binary that is both the relay and the reverse connector). Your phone opens the
app; the app reaches your servers through the relay. The servers Farseed manages need only SSH and
systemd (Debian, Ubuntu or Arch).

| Host | Relay | App | How |
| --- | --- | --- | --- |
| Docker (any Linux) | image from the static binary | Caddy image with automatic HTTPS | `packaging/docker/compose.yaml` |
| Debian, Ubuntu | static binary, systemd units | any static host | `packaging/install.sh` |
| Arch | package built from the source archive | any static host | `packaging/arch/PKGBUILD` |
| NixOS or Nix | `nix build .#farseed-relay` or `.#farseed-relay-static` | any static host | the flake |
| macOS | relay or connector under launchd | not a target | `packaging/relay/com.farseed.relay*.plist` |

macOS is supported as a relay and connector host only, not as a server Farseed manages. The
install checks run Debian, Ubuntu and Arch in throwaway containers and Docker Compose on loopback
(`scripts/check-m14-release.mjs`); macOS builds and tests run in CI.

## Release files

`scripts/preflight-release.sh --dry-run` builds every file below into `dist/release/` with a
`SHA256SUMS`, and publishes nothing:

- `farseed-relay-x86_64-linux` and `farseed-relay-aarch64-linux`: static relay binaries, built from
  `Cargo.lock` in the pinned toolchain;
- the source archive (`scripts/source-archive.sh`), which builds with no `git`: `build.rs` checks a
  recorded hash of the specification tree (`spec-tree.sha256`) instead of the submodule;
- `PKGBUILD` with the archive's checksum filled in, and a relay installer archive with the
  installer script and service templates;
- the app bundle `dist/served/` with its own `SHA256SUMS`; two builds in the pinned shell are
  byte-identical.

Check a file before you use it: `sha256sum -c SHA256SUMS --ignore-missing`.

## Docker Compose

```sh
cd packaging/docker
printf 'FARSEED_DOMAIN=farseed.example.org\nFARSEED_TLS=you@example.org\n' > .env
cp relay.toml.example relay.toml
docker compose up -d --build app
# Follow QUICKSTART.md to enroll the phone and add a server route to relay.toml.
docker compose build relay-check
docker compose run --rm relay-check
docker compose up -d
```

Every `docker compose` command reads the domain and the certificate setting from `.env`.

The app is served with the content policy and the other host headers of
`docs/release-runbook.md`; the relay is at `wss://<domain>/relay/` and starts only after
`check-config` accepts `relay.toml`. Compose publishes the app's HTTP and HTTPS ports on all
IPv4 interfaces by default. Set `FARSEED_BIND=127.0.0.1` for loopback only. The relay itself
listens inside the app's network namespace. Set
`FARSEED_RELAY_BINARY=dist/release/farseed-relay-aarch64-linux` in `.env` for an ARM64 host.
More:
`packaging/docker/README.md`.

## Debian and Ubuntu

As root, with the binary and the SHA-256 from `SHA256SUMS`:

```sh
sh packaging/install.sh --binary farseed-relay-x86_64-linux --sha256 <64 hex digits>
```

In order, stopping at the first failure, it checks the checksum before anything is installed;
installs `/usr/local/bin/farseed-relay`, the `farseed-relay` system user and the hardened systemd
units from `packaging/relay/`; creates `/etc/farseed-relay` at mode 0700 with a `relay.toml` from the
template, never replacing an existing one; and runs `farseed-relay check-config`. The template is
refused on purpose until its keys are real. Edit `/etc/farseed-relay/relay.toml` (keys:
`docs/upgrade.md`), then run the same command with `--start`: it starts the service only once the
check passes.

The relay needs a TLS certificate for its public name, either its own (`tls_cert`, `tls_key`) or
from a reverse proxy in front of it (`packaging/relay/caddy.Caddyfile.example`,
`nginx.conf.example`). `curl https://relay.example.org/healthz` answers `ok`.

## Arch

Build and install the package from the source archive, as `packaging/arch/README.md` describes,
then edit `/etc/farseed-relay/relay.toml` until `farseed-relay check-config --config
/etc/farseed-relay/relay.toml` passes and run `systemctl enable --now farseed-relay`. Or use
`packaging/install.sh` with the static binary.

## macOS (relay or connector host)

Build the relay on the Mac (`cargo build --locked --release -p farseed-relay`) or use one from CI.
The launchd templates `packaging/relay/com.farseed.relay.plist` (the relay) and
`com.farseed.relay-agent.plist` (a connector for a server behind NAT) say where the key, the
configuration and the binary go, and how to load them with `launchctl bootstrap system`. The
relay and connector use the dedicated `_farseedrelay` account. Create it before loading the
templates and give it access to the owner-only configuration directory (mode 0700). The
connector trusts macOS's certificate bundle (`/etc/ssl/cert.pem`); for a private certificate
authority, give `--ca-file <pem>`. Without either, it stops with that hint instead of guessing.

## Serving the app yourself

Copy `dist/served/` to any static host that sends the headers in `docs/release-runbook.md` ("What the
web host must send"), above all the content policy as a response header. Templates:
`packaging/web/Caddyfile.example` and `packaging/web/nginx.conf.example`. Then check the live origin
read-only: `scripts/preflight-release.sh --check-url https://farseed.example.org/ --bundle dist/served`.

## A server behind NAT

Run the connector on the server, or on a Mac or Linux host beside it:
`farseed-relay agent --relay wss://relay.example.org/ --key-file <path> --target <name:22> --local
<address:22>` under the shipped `farseed-relay-agent.service` (or the macOS template). The pairing
command prints the exact line. Details: `docs/open-relay.md`.
