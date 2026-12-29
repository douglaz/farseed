# Install matrix

For renting, see [paid relay access](paid-relay.md). Builds with the fixed publisher locator
offer the best-effort project relay. A paid operator can register the provider address automatically.
The manual relay instructions below apply to self-hosting.

Farseed has two parts to host: the **app** (a static directory, `dist/served/`) and the **relay**
(`farseed-relay`, one binary that is both the relay and the reverse connector). Your phone opens the
app; the app reaches your servers through the relay. The servers Farseed manages need only SSH and
systemd (Debian, Ubuntu or Arch).

| Host | Relay | App | How |
| --- | --- | --- | --- |
| Docker (Linux x86-64 or ARM64) | image from the static binary | Caddy image with automatic HTTPS | `packaging/docker/compose.yaml` |
| Debian, Ubuntu | static binary, systemd units | any static host | `packaging/install.sh` |
| Arch | package built from the source archive | any static host | `packaging/arch/PKGBUILD` |
| NixOS or Nix | `nix build .#farseed-relay` or `.#farseed-relay-static` | any static host | the flake |
| macOS | relay or connector under launchd | not a target | `packaging/relay/com.farseed.relay*.plist` |

macOS is supported as a relay and connector host only, not as a server Farseed manages; what has
and has not been proven there is under "macOS" below. The install checks run on Debian, Ubuntu and
Arch in throwaway containers and on Docker Compose over loopback
(`scripts/check-m14-release.mjs`). The project's verification for this release is from that lab.

## Control center and Bitcoin

The Control center installs on a NixOS machine that you bring, using the standard NixOS binary cache
and pinned upstream packages. The machine's system must be built from a revision of `NixOS/nixpkgs`
on GitHub. Servers rented in the app run Debian, Ubuntu or Arch. Setup requires at least 13 GiB of
free disk space and 3,914 MiB of usable RAM, which is what a 4 GiB test VM had after kernel
reservations. The first build compiles some packages.

On new NixOS 26.11 VMs with 2 CPUs, 4 GiB of RAM and no swap, every step and check passed, Tor
included, and the final check passed again after a restart. On one of them the final check first
failed because of the test's stand-in AI key, and passed after the key was renewed. A run without
such a stop took about ten minutes. At their peak they used 3.5 GiB of RAM and 11.6 GiB of disk
space; up to 7.6 GiB of the disk space stayed in use. Linking T3 Code to an account was left for
later, and no AI model was called. A slow download from GitHub can add many minutes.

A new pruned Bitcoin node needs **30 GiB free** on the filesystem that will hold its data. At block
978514, the chain state occupied 14,144,122,651 bytes and the block index occupied 135,927,090 bytes.
Allowing 2,000 MiB (2,097,152,000 bytes) for pruned block and undo files gives a total of 16,377,201,741
bytes, about 15.25 GiB. The 30 GiB floor leaves room for growth, database compaction and other
services on that filesystem. An existing chain database can restart below the floor.

Core starts pruned and downloads and validates the chain from Bitcoin peers. First sync can take
many hours or days. Its duration on a small server has yet to be measured. You can come back and
ask for progress. A current node has finished initial sync, has as many blocks as headers, has at
least one peer and has a latest block less than two hours old. The balance and Lightning recipes
check those conditions before reporting a result.

## Release files

Download the files for your host from the `v1.1.0` release page.

| File | What it is |
| --- | --- |
| `SHA256SUMS` | the checksum of every file below |
| `farseed-relay-x86_64-linux`, `farseed-relay-aarch64-linux` | the static relay and connector binary |
| `farseed-relay-install-1.1.0.tar.gz` | `install.sh`, the systemd units, the launchd templates and the `relay.toml` template |
| `farseed-web-1.1.0.tar.gz` | the app, as a `served/` directory with its own `SHA256SUMS` |
| `farseed-1.1.0.tar.gz` | the source, with the text of the specification it follows; it builds without `git` |
| `PKGBUILD` | the Arch recipe, with the source archive's checksum filled in |

Every block below starts in an empty directory with this:

```sh
base=https://github.com/douglaz/farseed/releases/download/v1.1.0
curl -fLO "$base/SHA256SUMS"
```

and checks each file against `SHA256SUMS` before using it. `sha256sum` prints `OK` beside each file
you downloaded except `SHA256SUMS` itself, and fails on a mismatch. The checksums catch a damaged download; they come from the
same page as the files, so they do not prove who made them. To check that, build the files yourself:
`scripts/preflight-release.sh --dry-run` at the release commit, in the pinned shell on x86-64 Linux,
gives the same bytes. This was checked for 1.0.0 with two builds on one machine, from checkouts at different
paths with different Cargo homes.

## Docker Compose

The app and the relay together, on an x86-64 Linux host with Docker and Docker Compose v2:

```sh
curl -fLO "$base/{farseed-1.1.0.tar.gz,farseed-web-1.1.0.tar.gz,farseed-relay-x86_64-linux}"
sha256sum -c SHA256SUMS --ignore-missing &&
  tar xzf farseed-1.1.0.tar.gz &&
  mkdir -p farseed-1.1.0/dist/release &&
  tar xzf farseed-web-1.1.0.tar.gz -C farseed-1.1.0/dist &&
  install -m 0755 farseed-relay-x86_64-linux farseed-1.1.0/dist/release/ &&
  cd farseed-1.1.0/packaging/docker &&
  printf 'FARSEED_DOMAIN=farseed.example.org\nFARSEED_TLS=you@example.org\n' > .env &&
  install -m 0644 relay.toml.example relay.toml &&
  docker compose up -d --build app
# Follow QUICKSTART.md to enroll the phone and add a server route to relay.toml.
docker compose build relay-check
docker compose run --rm relay-check
docker compose up -d
```

Replace the example domain and email with your own. The relay container reads `relay.toml` as an
unprivileged user. Keep the file readable in the container.

The app is served with the content policy and the other host headers of
`docs/release-runbook.md`; the relay is at `wss://<domain>/relay/` and starts only after
`check-config` accepts `relay.toml`. Compose publishes the app's HTTP and HTTPS ports on all
IPv4 interfaces by default. Set `FARSEED_BIND=127.0.0.1` for loopback only. The relay itself
listens inside the app's network namespace. On an ARM64 host, use `farseed-relay-aarch64-linux`
instead and set `FARSEED_RELAY_BINARY=dist/release/farseed-relay-aarch64-linux` in `.env`.
More: `packaging/docker/README.md`.

## Debian and Ubuntu

As root, on x86-64 (on ARM64, use `farseed-relay-aarch64-linux` throughout):

```sh
curl -fLO "$base/{farseed-relay-x86_64-linux,farseed-relay-install-1.1.0.tar.gz}"
sha256sum -c SHA256SUMS --ignore-missing &&
  tar xzf farseed-relay-install-1.1.0.tar.gz &&
  sum=$(sed -n 's/  farseed-relay-x86_64-linux$//p' SHA256SUMS) &&
  sh farseed-relay-install-1.1.0/install.sh --binary farseed-relay-x86_64-linux --sha256 "$sum"
```

In order, stopping at the first failure, it checks the checksum before anything is installed;
installs `/usr/local/bin/farseed-relay`, the `farseed-relay` system user and the hardened systemd
units; creates `/etc/farseed-relay` at mode 0700 with a `relay.toml` from the
template, never replacing an existing one; and runs `farseed-relay check-config`. The template is
refused on purpose until its keys are real. Edit `/etc/farseed-relay/relay.toml` (keys:
`docs/upgrade.md`), then run the same command with `--start`: it starts the service only once the
check passes. The 1.0.0 installer leaves a relay that already runs on its old program: restart it with
`systemctl restart farseed-relay`. Later installers restart it. Either way its open sessions end.

The relay needs a TLS certificate for its public name, either its own (`tls_cert`, `tls_key`) or
from a reverse proxy in front of it (`packaging/relay/caddy.Caddyfile.example`,
`nginx.conf.example`). `curl https://relay.example.org/healthz` answers `ok`.

## Arch

As an ordinary user with `base-devel` installed. The package compiles the relay and runs its tests,
which takes several minutes:

```sh
curl -fLO "$base/{PKGBUILD,farseed-1.1.0.tar.gz}"
sha256sum -c SHA256SUMS --ignore-missing &&
makepkg -si
```

Edit `/etc/farseed-relay/relay.toml` with `sudoedit`, then check it as the service user before starting:

```sh
sudo -u farseed-relay farseed-relay check-config --config /etc/farseed-relay/relay.toml &&
  sudo systemctl enable --now farseed-relay
```

You can also use the static binary and installer as on Debian.

## macOS (relay or connector host)

There is no macOS binary in the release. Build the relay on the Mac from the source archive, with
Rust and the Xcode command line tools installed:

```sh
curl -fLO "$base/{farseed-1.1.0.tar.gz,farseed-relay-install-1.1.0.tar.gz}"
awk '$2 == "farseed-1.1.0.tar.gz" || $2 == "farseed-relay-install-1.1.0.tar.gz"' SHA256SUMS > macos.SHA256SUMS
test "$(wc -l < macos.SHA256SUMS)" -eq 2 && shasum -a 256 -c macos.SHA256SUMS &&
  tar xzf farseed-1.1.0.tar.gz && tar xzf farseed-relay-install-1.1.0.tar.gz &&
  (cd farseed-1.1.0 && cargo build --locked --release -p farseed-relay) &&
  sudo mkdir -p /usr/local/bin &&
  sudo install -m 0755 farseed-1.1.0/target/release/farseed-relay /usr/local/bin/
```

The launchd templates in `farseed-relay-install-1.1.0/relay/`, `com.farseed.relay.plist` (the
relay) and `com.farseed.relay-agent.plist` (a connector for a server behind NAT), say where the
key, the configuration and the binary go, and how to load them with `launchctl bootstrap system`.
The relay and connector use the dedicated `_farseedrelay` account. Create it, its configuration
folder (owner-only, mode 0700) and its log files before loading the templates. Pick an ID below 500
that `dscl . -list /Users UniqueID` and `dscl . -list /Groups PrimaryGroupID` do not show yet (480
here):

```sh
sudo dscl . -create /Groups/_farseedrelay PrimaryGroupID 480
sudo dscl . -create /Users/_farseedrelay UniqueID 480
sudo dscl . -create /Users/_farseedrelay PrimaryGroupID 480
sudo dscl . -create /Users/_farseedrelay UserShell /usr/bin/false
sudo dscl . -create /Users/_farseedrelay NFSHomeDirectory /var/empty
sudo dscl . -create /Users/_farseedrelay IsHidden 1
sudo install -d -m 0700 -o _farseedrelay -g _farseedrelay /usr/local/etc/farseed-relay
sudo install -d -m 0755 /usr/local/var/log
sudo install -m 0640 -o _farseedrelay -g _farseedrelay /dev/null /usr/local/var/log/farseed-relay.log
sudo install -m 0640 -o _farseedrelay -g _farseedrelay /dev/null /usr/local/var/log/farseed-relay-agent.log
```

Put `relay.toml` and its TLS files, or the connector's key, in `/usr/local/etc/farseed-relay` owned
by `_farseedrelay`. The
connector trusts macOS's certificate bundle (`/etc/ssl/cert.pem`); for a private certificate
authority, give `--ca-file <pem>`. Without either, it stops with that hint instead of guessing.

What is proven, and what is not:

- **Covered by the macOS CI job:** the relay and connector build and exercise TLS on loopback.
  The certificate test loads `/etc/ssl/cert.pem`, expects a private relay certificate to be
  refused, then expects a connection after that certificate is added to a copy of the bundle.
- **Proven on Linux:** a connector reaches a relay over TLS and carries a paired SSH session, in the
  release check.
- **Not proven:** a connector on a Mac reaching a relay on a separate Linux host whose certificate a
  public authority signed, and the launchd templates loaded on a Mac. After you set one up, the
  connector's log (`/usr/local/var/log/farseed-relay-agent.log`) says whether the relay accepted it.

## Serving the app yourself

The relay installs above bring no app. Unpack it from `farseed-web-1.1.0.tar.gz`:

```sh
curl -fLO "$base/farseed-web-1.1.0.tar.gz"
sha256sum -c SHA256SUMS --ignore-missing &&
  tar xzf farseed-web-1.1.0.tar.gz && (cd served && sha256sum -c --quiet SHA256SUMS)
```

Copy `served/` to any static host that sends the headers in `docs/release-runbook.md` ("What the
web host must send"), above all the content policy as a response header. Templates:
`packaging/web/Caddyfile.example` and `packaging/web/nginx.conf.example`. Then check the live origin
read-only, from the unpacked source archive, with Node:
`node scripts/release-origin.mjs url https://farseed.example.org/ --bundle ../served`.

## Renting a server and prepaid credit: `poc-defaults.json`

Renting a server and prepaid AI credit read their services from `poc-defaults.json`, a file you put
beside the app's `index.html`. Without it the app still pairs your own servers and uses your own AI
key. The deployment details name `poc-defaults.json` and say how to correct a missing or invalid file.
All five fields are required, and everything in the file is public:

```json
{
  "provider_origin": "https://provider.example.org",
  "relay_url": "wss://farseed.example.org/relay/",
  "chat_endpoint": "https://credit.example.org/v1/chat/completions",
  "model": "example-model",
  "topup_sat": 1000
}
```

`provider_origin` is the server provider's API origin (HTTPS, no path), `relay_url` the relay the
app fills in for rented and paired servers, `chat_endpoint` and `model` the prepaid-credit AI
service, and `topup_sat` the suggested top-up (100 to 5,000 sat). The exact rules are in
[Deployment defaults](inference-credit.md#deployment-defaults). On a static host, copy the file into
the served directory. With Docker Compose, mount it into the app (`packaging/docker/README.md`).
Each rented server then needs a route on your relay: [A rented server](open-relay.md#a-rented-server).

## Voice (optional)

The release carries no voice files. Without them Farseed works in text: **Listen** answers "Voice is
unavailable. The text on screen has everything you need." and the microphone answers "The microphone
is unavailable. You can type instead." To add voice, prepare `dist/voice/` on an x86-64 Linux machine
with Nix and Python 3.12–3.14, as `voice/README.md` describes. It checks every file it downloads by
SHA-256 and puts the licence texts and the eSpeak NG source beside them. Then:

- **Docker Compose:** with `dist/voice/` in the directory you unpacked, add
  `COMPOSE_FILE=compose.yaml:compose.voice.yaml` to `.env` and run `docker compose up -d app`.
- **Any static host:** copy `dist/voice/` to `voice/` beside `index.html`, whole. Anyone who can
  download eSpeak NG from your host must be able to download its source and licence there too.

## Licences

Farseed is MIT or Apache-2.0.

| File | Where the notices are |
| --- | --- |
| the relay binaries | `farseed-relay licenses` prints them |
| the app archive | `served/THIRD-PARTY-NOTICES.txt`, also served by your host at `/THIRD-PARTY-NOTICES.txt` |
| the source archive | Farseed’s `LICENSE-MIT` and `LICENSE-APACHE` and the library notices. `LICENSE-SPEC.md` gives the terms of the specification under `spec/`, the same as Farseed’s, and names its two licence texts. |
| the installer archive | `LICENSE-MIT`, `LICENSE-APACHE` |
| the Arch package | `/usr/share/licenses/farseed-relay/` |
| the relay image you build | `/THIRD-PARTY-NOTICES.txt` |
| the app image you build | the app notices and the base image inventory in `/usr/share/licenses/farseed/IMAGE-NOTICES.txt` |
| the voice files you prepare | `voice/licenses/`, `voice/espeak-ng/SOURCE.md` and the model cards |

## A server behind NAT

Run the connector on the server, or on a Mac or Linux host beside it:
`farseed-relay agent --relay wss://relay.example.org/ --key-file <path> --target <name:22> --local
<address:22>` under the shipped `farseed-relay-agent.service` (or the macOS template). The pairing
command prints the exact line. Details: `docs/open-relay.md`.
