# Release runbook

For the operator who publishes Farseed: the page on one HTTPS origin and a `farseed-relay` for it.
It has two halves. **Dry-run checks** build and read; run them at any time. **The cutover** changes
what the public sees and happens only after the owner has said yes to that exact release. Nothing
in this repository deploys, edits DNS, pays or touches a live host, and no check here does either.

## What ships

- **The page**: the static directory `dist/served/` (`ARC-32`). It is installable from the browser
  menu. It ships `app.webmanifest`, `icon.svg` and an Apple touch icon (`apple-touch-icon.png`).
  It uses HTTP revalidation on reload, with no Service Worker.
- **The relay**: the `farseed-relay` binary, for machines the page reaches through it
  ([Self-host the relay](open-relay.md)), as static Linux binaries, a source archive, an Arch
  `PKGBUILD` and a Docker image ([Install matrix](install.md)).
- **Deployment settings**: an optional `poc-defaults.json` beside `index.html`
  ([Deployment defaults](inference-credit.md#deployment-defaults)). Everything in it is public,
  a `relay_key` included.

## Dry-run checks

In the pinned shell (`nix --extra-experimental-features 'nix-command flakes' develop .#web`), at the
commit you mean to release, with `git status --short` empty:

```sh
scripts/preflight-release.sh
nix --extra-experimental-features 'nix-command flakes' build .#farseed-relay
node scripts/check-m9-release.mjs
```

`preflight-release.sh` runs every step and names each one that fails:

| Step | What a pass means |
| --- | --- |
| `scripts/build-web.sh served` | `dist/served/` is a fresh build of this commit, with `.br` and `.gz` sidecars beside compressible files. The build reports the presence of the [fixed publisher relay locator](paid-relay.md#build-with-a-fixed-publisher-relay). |
| `tracer check-absence dist/served` | no test key, pin source or test switch is in it |
| `tracer check-csp dist/served` | the page carries exactly `ARC-33`'s policy |
| `scripts/check-local-paths.py dist/served` | no file in it holds a home directory, this checkout's path, its Cargo home or its target directory |
| `scripts/check-adr-0024.sh` | the WebAssembly build pulls in nothing ADR-0024 keeps out |
| `farseed-relay check-config` on the template | the shipped `relay.toml.example` is refused until its keys are real |
| `release-origin.mjs bundle dist/served` | manifest, icon and page wiring are right, both sidecars for each compressible file decode to its source, and nothing registers a Service Worker. It prints each file's SHA-256 |
| `release-origin.mjs fixture dist/served` | a loopback host that sends the headers below serves the bundle back byte for byte |
| `scripts/third_party_notices.py --check` | the licence notices in the relay and the app name every crate they link, at its locked version. After a change to `Cargo.lock`, run it without `--check` and commit the result |
| `scripts/release_scan.py` | no tracked file holds build-tool attribution, a private or tailnet address, or a credential |

`check-m9-release.mjs` runs that preflight, shows that each rule refuses a host or bundle that breaks
it, and opens the real bundle in headless Chromium at phone size in both themes: it creates a vault,
reloads, unlocks, and fails on any request that leaves the origin. Confirm Add to Home Screen on
physical iOS and Android devices at cutover.

Keep the commit and the SHA-256 list, which `node scripts/release-origin.mjs bundle dist/served`
prints again at any time. They are what you publish with the release and what every later check
compares against.

## What the web host must send

The files are not renamed per release, so the host's headers decide whether a phone runs one
release or a mix of two.

| Requirement | Why |
| --- | --- |
| HTTPS, one origin. A path prefix is fine: every URL in the bundle is relative | `ARC-32` |
| `Content-Security-Policy: script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'self'; connect-src https: wss:` on `index.html` and `worker.js`; the examples send it on all assets. Send one policy with each directive once | `ARC-32`, `ARC-33`. The page carries the policy itself, and the worker takes its policy from its own response |
| `X-Frame-Options: DENY` on `index.html`; the examples send it on all files. A policy in the page cannot forbid framing, so this is a header of its own | another site under the same domain could show the app inside its own page and lead a person to press buttons they do not see |
| `Cache-Control: no-cache` and an `ETag` on every file. No `immutable`, no long `max-age` | an old `worker.js` beside a new `pkg/tau_web_bg.wasm` cannot open a vault |
| Serve the negotiated `.br` or `.gz` sidecar with `Content-Encoding` and `Vary: Accept-Encoding` | the WASM is a large download and each encoding needs its own cached response. Serve the already compressed PNG directly |
| `text/html` for `.html`, `text/javascript` for `.js` and the voice files' `.mjs`, `text/css` for `.css`, `application/wasm` for `.wasm`, `application/manifest+json` for `.webmanifest`, `image/svg+xml` for `.svg`, `image/png` for `.png`, `text/plain` for `.txt` and `application/json` for optional settings | the browser compiles, installs and draws by type |
| No `Access-Control-Allow-Origin: *` | nothing needs it. If you do intend it, pass `--allow-wildcard-cors` to the check |
| No redirect from the address users open to another path or host | the check reads the address as given |

`Strict-Transport-Security` and `X-Content-Type-Options: nosniff` are good practice and not checked.

These are static-site examples. The automated dry run exercises a loopback HTTPS reference server.
Validate the server and configuration selected for launch with the host check below.

```caddyfile
app.example.org {
	root * /srv/farseed/current
	header Content-Security-Policy "script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'self'; connect-src https: wss:"
	header Cache-Control "no-cache"
	header X-Content-Type-Options "nosniff"
	header X-Frame-Options "DENY"
	@manifest path *.webmanifest
	header @manifest Content-Type "application/manifest+json"
	file_server {
		precompressed br gzip
	}
}
```

```nginx
server {
    listen 443 ssl;
    server_name app.example.org;
    root /srv/farseed/current;
    ssl_certificate     /etc/letsencrypt/live/app.example.org/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/app.example.org/privkey.pem;
    types {
        text/html                 html;
        text/javascript           js mjs;
        text/css                  css;
        application/wasm          wasm;
        application/manifest+json webmanifest;
        image/svg+xml             svg;
        image/png                 png;
        application/json          json;
        text/plain                txt;
    }
    add_header Content-Security-Policy "script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'self'; connect-src https: wss:" always;
    add_header Cache-Control "no-cache" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    etag on;
    gzip_static on;      # requires the http_gzip_static module
    gzip_vary on;
    # brotli_static on;  # requires ngx_brotli; verify Vary: Accept-Encoding on the served response
}
```

## Check a host without changing it

```sh
scripts/preflight-release.sh --check-url https://staging.example.org/ --bundle dist/served
```

It uses HTTPS GET requests with certificate verification. Supply the address you intend to
check, including the trailing slash. The check refuses redirects and reports only their status.
It limits each request to 20 seconds and bounds received and decompressed data to 64 MiB per asset
and 64 KiB for optional settings.

With `--bundle`, every asset must match the local build byte for byte. Without it, the check
inspects the page, boot script, worker, manifest, icons and app. It rejects missing policy on the
page or worker, malformed or extra policy, wrong MIME types, stale caching and accidental wildcard
CORS. Compressed responses need `Vary: Accept-Encoding`, and compressible assets of 4 KiB or more
must arrive compressed. The cache check accepts `no-cache` or `max-age=0, must-revalidate` with
an ETag or Last-Modified, or `no-store`. It also accepts common JavaScript and manifest MIME
aliases. It reports whether `poc-defaults.json` is present and whether it contains a public
`relay_key`. Use `--ca-file PEM` to trust a private certificate authority for staging.

`scripts/preflight-release.sh --check-served-headers` runs the same inspection against a loopback
host with the right headers: a reference for what a pass looks like.

## The relay

Follow [Self-host the relay](open-relay.md) with the templates in
[`packaging/relay/`](../packaging/relay/). In order:

1. Install `result/bin/farseed-relay` from the Nix build as `/usr/local/bin/farseed-relay`, keeping
   the binary it replaces as `farseed-relay.previous`.
2. Fill in `/etc/farseed-relay/relay.toml` from `relay.toml.example`: the public `wss://` URL, each
   browser's Relay AUTH public key under `[[client]]`, and each route.
3. `farseed-relay check-config --config /etc/farseed-relay/relay.toml` must print `is valid`. The
   systemd unit runs the same check before every start.
4. For TLS termination at a reverse proxy, use the
   [Caddy](../packaging/relay/caddy.Caddyfile.example) or
   [nginx](../packaging/relay/nginx.conf.example) relay template. Both forward WebSocket upgrades.
   The nginx template sets HTTP/1.1, `Upgrade $http_upgrade`,
   `Connection $connection_upgrade` and `Host $host`, with 660-second read and send timeouts.
   Use the loopback listener and omit the relay's TLS fields for either template.
   Enable `farseed-relay.service`, then open `https://relay.example.org/healthz` from a phone on
   mobile data. `ok` means the phone reaches the relay and trusts its certificate.
5. On each machine behind NAT, create the connector key with
   `farseed-relay keygen --out /etc/farseed-relay/agent.key` as the connector's service user.
   Add the printed public key and matching target under `[[agent]]` on the relay and restart it.
   Enable `farseed-relay-agent.service` on the NAT machine and pair it with **Behind home Wi-Fi / NAT**.
   The connector's log records any relay refusal.

A quick relay restart is safe during use: connectors return by themselves and work in the page continues.

## The dry run

`scripts/preflight-release.sh --dry-run` runs the release rehearsal. It writes the static relay
binaries, installer archive, source archive, web archive, Arch `PKGBUILD` and `SHA256SUMS` to
`dist/release/`. It also builds the relay and app images locally and removes them after the build
check. It reads each release artifact, unpacked, for machine-local paths.
It then installs from those files alone, following
`docs/install.md`: the installer on fresh Debian, Ubuntu and Arch containers, the Docker Compose
images, and the whole Arch package built by `makepkg` with the relay's tests and installed by
`pacman` (`scripts/check-m14-release.mjs --kept-files`, several minutes, with downloads from the
Arch mirrors and crates.io). The install matrix follows (`scripts/check-m14-release.mjs`: Debian,
Ubuntu and Arch containers, Docker Compose on loopback, a pairing through each relay), and the files
must still match `SHA256SUMS` after it. Last, it prints the switch-on checklist below. It creates no
tag, pushes nothing and contacts no live relay or provider. Keep its output: the artifact list with
checksums is what a release publishes.

The release carries no voice files. An operator adds them as `docs/install.md` ("Voice") describes. A
host that distributes them also distributes eSpeak NG (GPL-3.0-or-later), so its source archive and
licence must stay beside it; the preparer puts them there. Before an app image goes to a registry,
read `packaging/docker/IMAGE-NOTICES.txt`: whoever pushes the image distributes the Alpine packages
in it, and the GPL ones need their source offered too.

The advisory scan runs beside it with a local copy of the pinned snapshot:
`python3 -B scripts/check-advisories.py --db <advisory-db at scripts/advisory-db.pin>`.

## Switch-on checklist

Each step is the owner's decision, taken one at a time (`D9`, `D7`, `D8`); nothing in this
repository takes any of them.

1. **Final tag and artifacts (`D9`).** Tag the checked commit `v1.1.0` and attach
   `dist/release/*` with its `SHA256SUMS`. Mark it as the latest release, with no announcement.
2. **Pairing script pin.** The pairing command fetches `scripts/pair-machine.sh` by commit and
   checksum. If the script changes, verify its published commit and checksum before re-pinning.
3. **Images in a registry (`D9`).** Only with a separate go; until then each host builds its own.
4. **A hosted copy of the app and its DNS name (`D9`).** The cutover below, for that origin.
5. **The deployed relay (`D7`).** Renewing or replacing its pass before it expires, or any change to a
   live relay, is the owner's.
6. **Proof outside the lab (`D8`).** A real phone, a real installer run and a capped inference
   spend, when the owner chooses.
7. **Announcement (`D9`).**

Rolling a release back is one command on the web host (step 1 of "Rollback") and one on the relay
host (put the previous binary back and restart).

## The cutover

Only with the owner's yes for this commit, this origin and this relay address.

1. Run the dry-run checks at the release commit and keep `dist/served/` and its SHA-256 list.
2. Copy `dist/served/` to a new directory on the host, such as `/srv/farseed/releases/<commit>/`,
   with `poc-defaults.json` added. Leave the directory being served untouched.
3. Point a staging address at the new directory and run `--check-url` on it with
   `--bundle dist/served`. Fix the host, not the check, until it passes.
4. In `/srv/farseed`, prepare the new symlink, then rename it over the old one with
   `ln -s releases/<commit> current.next && mv -Tf current.next current`.
5. Run `--check-url https://app.example.org/ --bundle dist/served` against the public address.
6. On a phone: open the address, add it to the home screen, create a vault, reload, unlock, and open
   the relay's `/healthz`.
7. Publish the commit and the SHA-256 list.

## Rollback

Before going back to 1.0.0, tap **Show devices** and check that no key removal is still waiting under any
server (`docs/upgrade.md`).

1. In `/srv/farseed`, point `current` back with
   `ln -s releases/<previous> current.next && mv -Tf current.next current`.
2. Run `--check-url` against the public address with `--bundle` set to a build of the previous
   commit. The cache headers require revalidation on the next load.
3. For the relay: put `farseed-relay.previous` back, restore the previous `relay.toml` if it changed,
   run `check-config` and restart the unit.

A rollback changes code, not data. Vaults stay in each phone's browser storage and are not touched.
Within 1.x an older build refuses, unchanged, a vault that a newer build wrote in a newer journal
format, and the newer build opens it again (`docs/upgrade.md`).

## Afterwards: watching the origin

The page is only as trustworthy as the host that serves it (`OPN-15`). Anyone can check it, and the
check means most when it runs on a machine the host's operator does not control:

```sh
git clone --recurse-submodules https://github.com/douglaz/farseed.git && cd farseed
git checkout <released commit> && git submodule update --init
nix --extra-experimental-features 'nix-command flakes' develop .#web --command scripts/build-web.sh served
nix --extra-experimental-features 'nix-command flakes' develop .#web --command \
  scripts/preflight-release.sh --check-url https://app.example.org/ --bundle dist/served
```

Exit status 1 names each file that differs from the source's build. Run it on a schedule and after
every announced release. A watcher's own build must give the published SHA-256 list first; if it
does not, that is a build difference to report, not yet evidence about the host.

Two builds of one checkout on one machine, each compiled from scratch, gave the same list. Builds on other machines have not been compared, and `OPN-15` stays open until an independent
party runs this watch.
