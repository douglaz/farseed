# The app and the relay with Docker Compose

`compose.yaml` serves the app (the `dist/served` bundle, behind Caddy with automatic HTTPS and the
page's content policy as a response header) and the relay at `wss://<domain>/relay/`, from one
domain name. The relay starts only after `farseed-relay check-config` accepts `relay.toml`.

From the repository root, with the release relay binary and the served bundle in place
(`scripts/preflight-release.sh --dry-run` makes both, or `nix build .#farseed-relay-static` and
`scripts/build-web.sh served`):

```sh
mkdir -p dist/release && install -m 0755 "$(nix build .#farseed-relay-static --no-link --print-out-paths)/bin/farseed-relay" dist/release/farseed-relay-x86_64-linux
cd packaging/docker
cp relay.toml.example relay.toml   # fill in the browser and connector keys; chmod 644
FARSEED_DOMAIN=app.example.org FARSEED_TLS=you@example.org docker compose up -d --build
docker compose run --rm relay-check   # the configuration check alone
```

`FARSEED_TLS` is an email address for automatic certificates, or a certificate and key path inside
the app container (`/certs/cert.pem /certs/key.pem`) for one you already have. Ports 80 and 443
must reach the host; `FARSEED_HTTP_PORT`, `FARSEED_HTTPS_PORT` and `FARSEED_BIND` move them.

| File | What it is |
| --- | --- |
| `relay.Dockerfile` | the static relay binary alone (`FROM scratch`), as user 65532 |
| `app.Dockerfile` | Caddy (pinned by digest) with `Caddyfile` and `dist/served` |
| `Caddyfile` | the bundle with the host headers of `docs/release-runbook.md`, and `/relay/` forwarded |
| `compose.yaml` | `relay-check`, then `relay`, and `app` |
| `relay.toml.example` | the relay behind Caddy: a `wss://<domain>/relay/` URL and no TLS of its own |

Nothing here is pushed to a registry; images are built on the host that runs them.
`scripts/check-m14-release.mjs` brings this file up on loopback and pairs a lab server through it.
