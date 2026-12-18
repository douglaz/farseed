# Release runbook

For the operator who publishes Farseed: the page on one HTTPS origin and a `farseed-relay` for it.
It has two halves. **Dry-run checks** build and read; run them at any time. **The cutover** changes
what the public sees and happens only after the owner has said yes to that exact release. Nothing
in this repository deploys, edits DNS, pays or touches a live host, and no check here does either.

## What ships

- **The page**: the static directory `dist/served/` (`ARC-32`). It is installable from the browser
  menu (`app.webmanifest`, `icon.svg`) and has no Service Worker, so a phone never runs a copy the
  host no longer serves.
- **The relay**: the `farseed-relay` binary, for machines the page reaches through it
  ([Self-host the relay](open-relay.md)).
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
| `scripts/build-web.sh served` | `dist/served/` is a fresh build of this commit, with `.br` and `.gz` files beside each file |
| `tracer check-absence dist/served` | no test key, pin source or test switch is in it |
| `tracer check-csp dist/served` | the page carries exactly `ARC-33`'s policy |
| `scripts/check-adr-0024.sh` | the WebAssembly build pulls in nothing ADR-0024 keeps out |
| `farseed-relay check-config` on the template | the shipped `relay.toml.example` is refused until its keys are real |
| `release-origin.mjs bundle dist/served` | manifest, icon and page wiring are right, every compressed file decodes to its source, and nothing registers a Service Worker. It prints each file's SHA-256 |
| `release-origin.mjs fixture dist/served` | a loopback host that sends the headers below serves the bundle back byte for byte |
| `scripts/release_scan.py` | no tracked file holds build-tool attribution, a private or tailnet address, or a credential |

`check-m9-release.mjs` runs that preflight, shows that each rule refuses a host or bundle that breaks
it, and opens the real bundle in headless Chromium at phone size in both themes: it creates a vault,
reloads, unlocks, and fails on any request that leaves the origin.

Keep the commit and the SHA-256 list, which `node scripts/release-origin.mjs bundle dist/served`
prints again at any time. They are what you publish with the release and what every later check
compares against.

## What the web host must send

The files are not renamed per release, so the host's headers decide whether a phone runs one
release or a mix of two.

| Requirement | Why |
| --- | --- |
| HTTPS, one origin. A path prefix is fine: every URL in the bundle is relative | `ARC-32` |
| `Content-Security-Policy: script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'self'; connect-src https: wss:` on every response, exactly, and no second policy | `ARC-32`, `ARC-33`. The page carries the policy itself, but a worker takes its policy from its own response: without the header `worker.js` runs under none, and nothing in the page notices |
| `Cache-Control: no-cache` and an `ETag` on every file. No `immutable`, no long `max-age` | an old `worker.js` beside a new `pkg/tau_web_bg.wasm` cannot open a vault |
| The `.br` or `.gz` file sent with `Content-Encoding` and `Vary: Accept-Encoding` | the app is 4.8 MB plain and 1.3 MB as Brotli |
| `application/wasm` for `.wasm`, `application/manifest+json` for `.webmanifest`, `image/svg+xml` for `.svg` | the browser compiles, installs and draws by type |
| No `Access-Control-Allow-Origin: *` | nothing needs it. If you do intend it, pass `--allow-wildcard-cors` to the check |
| No redirect from the address users open to another path or host | the check reads the address as given |

`Strict-Transport-Security` and `X-Content-Type-Options: nosniff` are good practice and not checked.

Two starting points. Neither is exercised by this repository's checks: the check in the next
section decides whether a host is right.

```caddyfile
app.example.org {
	root * /srv/farseed/current
	header Content-Security-Policy "script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'self'; connect-src https: wss:"
	header Cache-Control "no-cache"
	header X-Content-Type-Options "nosniff"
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
    include mime.types;
    types { application/manifest+json webmanifest; application/wasm wasm; }
    add_header Content-Security-Policy "script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'self'; connect-src https: wss:" always;
    add_header Cache-Control "no-cache" always;
    add_header X-Content-Type-Options "nosniff" always;
    etag on;
    gzip_static on;      # brotli_static on; needs the ngx_brotli module
}
```

## Check a host without changing it

```sh
scripts/preflight-release.sh --check-url https://staging.example.org/ --bundle dist/served
```

It sends GET requests only, with no cookie or sign-in, and never clicks or submits anything. It
reads every file of the bundle from that address and fails, naming the file, on a status other
than 200, a missing or different policy header, a cacheable file, an uncompressed file of 4 KiB or more,
a wrong type, a wildcard CORS header, or a file that is not byte for byte the local build. It
reports `poc-defaults.json` by its field names only. Without `--bundle` it reads the page, worker,
manifest, icon and app and compares nothing. `--ca-file PEM` trusts a private certificate authority
for a staging host.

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
4. Enable `farseed-relay.service`, then open `https://relay.example.org/healthz` from a phone on
   mobile data. `ok` means the phone reaches the relay and trusts its certificate.
5. For each machine behind NAT: `farseed-relay keygen` on that machine, its public key under
   `[[agent]]` on the relay, restart the relay, enable `farseed-relay-agent.service` there, and pair
   the machine with **Behind home Wi-Fi / NAT**. The connector's log says so if the relay refuses it.

A quick relay restart is safe during use: connectors return by themselves and work in the page continues.

## The cutover

Only with the owner's yes for this commit, this origin and this relay address.

1. Run the dry-run checks at the release commit and keep `dist/served/` and its SHA-256 list.
2. Copy `dist/served/` to a new directory on the host, such as `/srv/farseed/releases/<commit>/`,
   with `poc-defaults.json` added. Leave the directory being served untouched.
3. Point a staging address at the new directory and run `--check-url` on it with
   `--bundle dist/served`. Fix the host, not the check, until it passes.
4. Switch the public address to the new directory in one step: `ln -sfn releases/<commit> current`.
5. Run `--check-url https://app.example.org/ --bundle dist/served` against the public address.
6. On a phone: open the address, add it to the home screen, create a vault, reload, unlock, and open
   the relay's `/healthz`.
7. Publish the commit and the SHA-256 list.

## Rollback

1. Point `current` back at the previous release directory: `ln -sfn releases/<previous> current`.
2. Run `--check-url` against the public address with `--bundle` set to a build of the previous
   commit. A pass means every phone gets the previous release on its next load: the headers above
   leave nothing cached to wait out.
3. For the relay: put `farseed-relay.previous` back, restore the previous `relay.toml` if it changed,
   run `check-config` and restart the unit.

A rollback changes code, not data. Vaults stay in each phone's browser storage and are not touched.
Whether an older build reads a vault that a newer build has written depends on the two releases, so
check that before rolling back across a change to the store.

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
