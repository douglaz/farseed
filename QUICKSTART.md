# Quick start: self-host Farseed in about fifteen minutes

This is the shortest path to a working setup: the app and the relay on one Docker host with a
domain name, then your phone paired with one of your Linux servers. Other ways to install are in
`docs/install.md`. To reproduce the browser journey with local fixtures instead, see
`docs/reproduce.md` in the repository.

## Before you start

- An x86-64 Linux host with Docker and Docker Compose v2 (for ARM64, see `docs/install.md`), ports 80 and 443 reachable from the internet, and a domain name pointing at
  it (here `farseed.example.org`).
- A Linux server with systemd that you can log in to over SSH (Debian, Ubuntu or Arch). For the
  standard setup, the login must be root or have sudo without a password.
- A phone with Android Chrome, or a desktop Chromium browser.
- For work the AI does: your own HTTPS chat completions endpoint and key, or a Lightning wallet for
  prepaid credit. Pairing, live health and the standard setup need neither.

## 1. Download the release files (2 minutes)

In an empty directory on the Docker host:

```sh
base=https://github.com/douglaz/farseed/releases/download/v1.1.0
curl --fail-early -fLO "$base/{SHA256SUMS,farseed-1.1.0.tar.gz,farseed-web-1.1.0.tar.gz,farseed-relay-x86_64-linux}" &&
  sha256sum -c SHA256SUMS --ignore-missing &&
  tar xzf farseed-1.1.0.tar.gz &&
  mkdir -p farseed-1.1.0/dist/release &&
  tar xzf farseed-web-1.1.0.tar.gz -C farseed-1.1.0/dist &&
  install -m 0755 farseed-relay-x86_64-linux farseed-1.1.0/dist/release/
```

`sha256sum` must print `OK` for each of the three files. To build them yourself instead, run
`scripts/preflight-release.sh --dry-run` from a checkout (`docs/release-runbook.md`).

## 2. Start the app (3 minutes)

```sh
cd farseed-1.1.0/packaging/docker
printf 'FARSEED_DOMAIN=farseed.example.org\nFARSEED_TLS=you@example.org\n' > .env
install -m 0644 relay.toml.example relay.toml
docker compose up -d --build app
```

Open `https://farseed.example.org/` once the certificate is issued. The relay container reads `relay.toml` as an unprivileged user, so keep the file readable in the container.
The relay starts in step 4,
once `relay.toml` holds your phone's key and a route to your server: until then its configuration
check refuses the example keys on purpose.

## 3. Open the app on your phone (2 minutes)

1. Open `https://farseed.example.org/` in Chrome and add it to the home screen.
2. If the page opens on a welcome, tap **Get started**. Create a vault with a passphrase, and write down the 12-word recovery phrase it shows.
3. Tap **Connect a server I already have**.

## 4. Pair your server (3 minutes)

This is for a server the relay can reach itself (a public, Tailnet or LAN address). For a server
behind home Wi-Fi or NAT, choose **Behind home Wi-Fi / NAT** instead and follow
`docs/open-relay.md` for its connector.

1. Under **Where is your server?** choose **Direct SSH**, and enter
   `wss://farseed.example.org/relay/` under **Your relay**.
2. Tap **Copy pairing command** and run it on your server, from a trusted console, as the login
   Farseed should use. It is a POSIX `sh` script, which also needs `flock` (util-linux), fetched at a
   pinned commit and checked by SHA-256 before it runs; it adds one tagged line to `authorized_keys`
   and changes nothing else. `authorized_keys` must be a regular file: the script refuses a
   symbolic link or anything else.
3. Paste the code it prints into **Paste pairing code**. When the command added this phone's key,
   the app moves on by itself to **Confirm your server**; otherwise check what it read and tap
   **Continue**.
4. Before you connect, let the relay in on this phone. Tap **← Back**, open **Relay access for this
   phone** and tap **Copy relay entry**: a `[[client]]` entry with this phone's key and your server
   as its destination. (If you skip this, **Connect server** stops with "Your relay does not know
   this phone yet." and offers the same entry to copy.) In `relay.toml` on the Docker host, set
   `url` to `wss://farseed.example.org/relay/`, replace the example `[[client]]` entry with the one
   you copied, and replace the `[[agent]]` entry with a route to the same server:

   ```toml
   [[direct]]
   target = "203.0.113.7:22"   # the destination in the entry you copied
   ```

   Then start the relay:

   ```sh
   docker compose up -d --build
   ```

   It runs the configuration check first and starts the relay only if `relay.toml` passes;
   `docker compose run --rm relay-check` names the first problem. After a later change to
   `relay.toml`, run `docker compose run --rm relay-check && docker compose restart relay`.
5. Tap **Continue** to come back to **Confirm your server**. Open **Technical details** and check
   that the Ed25519 fingerprint matches what the script printed. Keep or change the suggested
   name, tick the two approvals and tap **Connect server**. It signs in once to check the server,
   saves it, and its live health card appears.

If anything fails, the page names the problem in plain words; every case is in
`docs/troubleshooting.md`. `sh pair-machine.sh --check` on the server checks its side without
changing anything.

## 5. Put it to work

Tap **Install the Standard AI Bundle** on the server's page: Farseed's own fixed steps set it up, with no
AI and no credit (`docs/standard-setup.md`). For anything else choose your inference (your own
endpoint and key, or prepaid credit), then say what you want: "what is using my disk space?", "fix the
web server". Review the proposed changes before approving them. Farseed runs the approved work and
verifies the result.
Farseed records each command on the server before it runs it, so a disk at 90% full or more must be
freed by hand first: the server's health card gives a command that lists the largest folders.

## Next

- Add a second phone or computer: **Devices** in the app.
- Rent servers or use prepaid credit: put `poc-defaults.json` beside the app (`docs/install.md`),
  then add each rented server to your relay (`docs/open-relay.md`, "A rented server").
- Upgrade later: `docs/upgrade.md` (new binary, `check-config`, restart).
- What is and is not protected: `SECURITY.md`; known limits: `docs/release-notes-1.1.md`.
