# Quick start: self-host Farseed in about fifteen minutes

This is the shortest path to a working setup: the app and the relay on one Docker host with a
domain name, then your phone paired with one of your Linux servers. Other ways to install are in
`docs/install.md`. To reproduce the browser journey with local fixtures instead, see
`docs/reproduce.md`.

## Before you start

- A Docker host with ports 80 and 443 reachable from the internet, and a domain name pointing at
  it (here `farseed.example.org`).
- A Linux server with systemd that you can log in to over SSH (Debian, Ubuntu or Arch).
- A phone with Android Chrome, or a desktop Chromium browser.
- Your own HTTPS inference endpoint and key, or a Lightning wallet for prepaid credit. Pairing and
  live health need neither.

## 1. Build the release files (5 minutes)

On any x86_64 Linux machine with Nix, from a checkout with its `spec/` submodule:

```sh
nix --extra-experimental-features 'nix-command flakes' develop .#web --command scripts/preflight-release.sh --dry-run
```

It builds the app (`dist/served/` with `SHA256SUMS`), the static relay binary and the images, runs
the install checks in throwaway containers, prints every artifact with its checksum, and publishes
nothing. Copy the checkout with `dist/` to the Docker host if it is another machine.

## 2. Start the app and the relay (5 minutes)

```sh
cd packaging/docker
cp relay.toml.example relay.toml
FARSEED_DOMAIN=farseed.example.org FARSEED_TLS=you@example.org docker compose up -d --build
```

Open `https://farseed.example.org/` once the certificate is issued. `relay.toml` has no browser
keys yet, so the relay refuses every session; step 4 adds yours.

## 3. Open the app on your phone (2 minutes)

1. Open `https://farseed.example.org/` in Chrome and add it to the home screen.
2. Create a vault with a passphrase. Write down the 12-word recovery phrase it shows.
3. On the first screen, tap **I already have a server**.

## 4. Pair your server (3 minutes)

1. Under **Where is your server?** choose **Direct SSH** (or **Behind home Wi-Fi / NAT** for a
   server with no public address), and enter the relay address `wss://farseed.example.org/relay/`.
2. Under **Relay access for this phone**, tap **Copy relay entry** and add that `[[client]]` entry
   to `relay.toml` on the Docker host, then apply it:

   ```sh
   docker compose run --rm relay-check && docker compose restart relay
   ```

3. Tap **Copy pairing command** and run it on your server, from a trusted console, as the login
   Farseed should use. It is a POSIX `sh` script fetched at a pinned commit and checked by SHA-256
   before it runs; it adds one tagged line to `authorized_keys` and changes nothing else.
4. Paste the pairing code it prints into **Paste pairing code**, check that the server identity
   (Ed25519 fingerprint) matches what the script printed, and tap **Continue**. Confirm the server,
   and its live health card appears.

If anything fails, the page names the problem in plain words; every case is in
`docs/troubleshooting.md`. `sh pair-machine.sh --check` on the server checks its side without
changing anything.

## 5. Put it to work

Choose your inference (your own endpoint and key, or prepaid credit), then say what you want:
"install the Standard AI Bundle", "why is my disk full?", "fix the web server". Farseed shows each
step for your approval, keeps a restore point before changes, and verifies the result.

## Next

- Add a second phone or computer: **Devices** in the app.
- Upgrade later: `docs/upgrade.md` (new binary, `check-config`, restart).
- What is and is not protected: `SECURITY.md`; known limits: `docs/release-notes-1.0.md`.
