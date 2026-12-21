# The app and the relay with Docker Compose

`compose.yaml` serves the app (the `dist/served` bundle, behind Caddy with automatic HTTPS and the
page's content policy as a response header) and the relay at `wss://<domain>/relay/`, from one
domain name. The relay starts only after `farseed-relay check-config` accepts `relay.toml`.

`docs/install.md` ("Docker Compose") sets this up from the release files. From a checkout instead,
build the served bundle and the relay binary (`scripts/preflight-release.sh --dry-run` makes both, or
`scripts/build-web.sh served` and the first line here), then from the repository root:

```sh
mkdir -p dist/release && install -m 0755 "$(nix build .#farseed-relay-static --no-link --print-out-paths)/bin/farseed-relay" dist/release/farseed-relay-x86_64-linux
cd packaging/docker
printf 'FARSEED_DOMAIN=app.example.org\nFARSEED_TLS=you@example.org\n' > .env
install -m 0644 relay.toml.example relay.toml
docker compose up -d --build app
# Follow QUICKSTART.md to enroll the phone and add a server route to relay.toml.
docker compose up -d --build
docker compose run --rm relay-check   # the configuration check alone
```

Every `docker compose` command needs `FARSEED_DOMAIN` and `FARSEED_TLS`; `.env` beside
`compose.yaml` keeps them for the later ones. `docker compose up -d --build app` starts the app
alone, before `relay.toml` has a browser key. After a change to `relay.toml`, run
`docker compose run --rm relay-check && docker compose up -d && docker compose restart relay`.

`FARSEED_TLS` is an email address for automatic certificates, or a certificate and key path inside
the app container (`/certs/cert.pem /certs/key.pem`) for one you already have. Ports 80 and 443
are published on all IPv4 interfaces by default. `FARSEED_HTTP_PORT`, `FARSEED_HTTPS_PORT`
and `FARSEED_BIND` control those bindings. For ARM64, set
`FARSEED_RELAY_BINARY=dist/release/farseed-relay-aarch64-linux` in `.env`. The `relay-check`
service builds the image used by both relay services.

Run `docker compose config --quiet` from this directory to check `.env`, `compose.yaml` and any
overrides without printing interpolated settings. If Compose reports an error, check the field
in the named file:

| Field | Correct it in |
| --- | --- |
| `FARSEED_DOMAIN`, `FARSEED_TLS` | In `.env`, set the host name without a scheme or path, and use a certificate email or the two container PEM paths. Run `docker compose logs app` if certificate setup fails. |
| `FARSEED_BIND`, `FARSEED_HTTP_PORT`, `FARSEED_HTTPS_PORT` | In `.env`, choose a local bind address and two free host ports. |
| `FARSEED_RELAY_BINARY` | In `.env`, name the release binary for the host architecture, relative to the release directory. |
| `FARSEED_APP_IMAGE`, `FARSEED_RELAY_IMAGE` | In `.env`, use valid image names and tags, or omit these fields to use the default local names. |
| `COMPOSE_FILE` | In `.env`, list existing Compose files, beginning with `compose.yaml`. |
| `services.app.volumes` | In `compose.override.yaml` or `compose.voice.yaml`, point each source at an existing file or directory of the correct type. |
| `relay.toml` mount | Keep `relay.toml` beside `compose.yaml`, readable by the relay user. Run `docker compose run --rm relay-check` to check its fields. |

To use a certificate you already have, or to add the renting and credit settings
(`poc-defaults.json`, `docs/install.md`), mount them into the app with a `compose.override.yaml`
beside `compose.yaml`; keep only the lines you need:

```yaml
services:
  app:
    volumes:
      - ./certs:/certs:ro                                             # cert.pem and key.pem
      - ./poc-defaults.json:/srv/farseed/poc-defaults.json:ro
```

For the certificate, also set `FARSEED_TLS=/certs/cert.pem /certs/key.pem` in `.env`. Compose reads
`compose.override.yaml` by itself unless `.env` sets `COMPOSE_FILE`; then add it to that list, as in
`COMPOSE_FILE=compose.yaml:compose.voice.yaml:compose.override.yaml`. Run
`docker compose up -d app` after a change.

The images hold no voice files, and the app works in text without them. To add voice, prepare
`dist/voice/` (`voice/README.md`), put this in `.env` and run `docker compose up -d app`:

```sh
COMPOSE_FILE=compose.yaml:compose.voice.yaml
```

| File | What it is |
| --- | --- |
| `relay.Dockerfile` | the static relay binary alone (`FROM scratch`), as user 65532 |
| `app.Dockerfile` | Caddy (pinned by digest) with `Caddyfile` and `dist/served` |
| `Caddyfile` | the bundle with the host headers of `docs/release-runbook.md`, and `/relay/` forwarded |
| `compose.yaml` | `relay-check`, then `relay`, and `app` |
| `compose.voice.yaml` | optional: `dist/voice` mounted read-only at `/voice/` |
| `IMAGE-NOTICES.txt` | the licences of Caddy and the Alpine packages in the app image |
| `relay.toml.example` | the relay behind Caddy: a `wss://<domain>/relay/` URL and no TLS of its own |

Nothing here is pushed to a registry; images are built on the host that runs them.
`scripts/check-m14-release.mjs` brings this file up on loopback and pairs a lab server through it.
