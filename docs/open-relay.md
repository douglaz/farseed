# Self-host the relay

For renting, see [paid relay access](paid-relay.md). Builds with the fixed publisher locator
offer the best-effort project relay. A paid operator can register the provider address automatically.
The manual relay instructions below apply to self-hosting.

The page reaches a machine's SSH server through a relay: a WebSocket-to-TCP bridge. `farseed-relay`
is one you can run yourself. It is not an open proxy: it reaches only the destinations you list, for
the browser keys you list, and the SSH session inside it runs end to end between the page and the
machine's `sshd`. The page pins the machine's Ed25519 host key from its pairing code and refuses any
other key; the relay never sees the session's plaintext and cannot vouch for a host key.

Build it from this repository with Nix, which needs nothing else installed:

```sh
nix --extra-experimental-features 'nix-command flakes' build .#farseed-relay
sudo install -m 0755 result/bin/farseed-relay /usr/local/bin/
```

Or use Cargo in the pinned shell: `cargo build --locked --release -p farseed-relay`.

[`packaging/relay/`](../packaging/relay/) holds templates to copy and edit:
[`relay.toml.example`](../packaging/relay/relay.toml.example), hardened systemd units for
[the relay](../packaging/relay/farseed-relay.service) and
[the connector](../packaging/relay/farseed-relay-agent.service), and reverse-proxy settings for
[Caddy](../packaging/relay/caddy.Caddyfile.example) and
[nginx](../packaging/relay/nginx.conf.example). Each starts with its setup steps.

## Run the relay

Write a configuration, for example `/etc/farseed-relay/relay.toml`:

```toml
url = "wss://relay.example.org/"     # the public URL; the page's relay field must equal it
listen = "0.0.0.0:443"
tls_cert = "/etc/farseed-relay/fullchain.pem"
tls_key = "/etc/farseed-relay/privkey.pem"
auth_skew_secs = 120                  # how far a signed AUTH's clock may be off, default 120
max_sessions_per_client = 16          # open sessions per browser key, default 16
idle_timeout_secs = 600               # close a session after this long without data, 30 to 3600

[[client]]                            # one per browser
pubkey = "<the page's relay AUTH public key, 64 hex digits>"
destinations = ["203.0.113.7:22", "home-lab:22"]

[[direct]]                            # a machine the relay dials itself
target = "203.0.113.7:22"

[[agent]]                             # a reverse connector for a machine behind NAT
pubkey = "<the connector's public key>"
targets = ["home-lab:22"]
```

Check it, then run it:

```sh
farseed-relay check-config --config /etc/farseed-relay/relay.toml
farseed-relay serve --config /etc/farseed-relay/relay.toml
```

`check-config` prints one line and exits 0, or names the first problem. It also checks that the TLS
key is readable by its owner only (`chmod 600`) and that every listed browser key has a route to
each of its destinations. Changes to the file or the certificate take effect when you restart the
relay. Connectors come back by themselves, and work in progress in
the page continues after a quick restart.

Keep `idle_timeout_secs` above 300: the page can wait five minutes on a command that prints nothing.

`GET https://relay.example.org/healthz` answers `ok` while the relay accepts connections, and says
nothing about keys or destinations. Open it in the phone's browser to see whether the phone reaches
the relay and trusts its certificate.

Without `tls_cert` and
`tls_key` the relay listens on loopback only, for a TLS reverse proxy in front of it that forwards
WebSocket upgrades. The URL's path, for example `wss://example.org/farseed/`, is the prefix every
request uses. The startup line reports the actual bound address. For a local TLS test, set
`listen = "127.0.0.1:0"` and `url = "wss://127.0.0.1:0/"` to use the assigned port in that URL too.

The page's relay AUTH public key appears after **Show public keys** for a saved machine, as the
**Relay AUTH public key**. Unknown fields, repeated keys, a route listed twice and malformed keys
or targets stop the relay at start.

What the relay checks, in order, for each browser connection to `v1/tcp/<host>/<port>`: a fresh,
single-use challenge; one signed AUTH (kind 22242) naming this URL, that challenge and that
destination, within the clock skew; a key on the `[[client]]` list; a destination on that key's
list; a route, either a `[[direct]]` entry or a connector currently holding the target; and the key's
session cap and destination's dial budget. Each destination allows one attempt per second and at
most eight in any ten-second window, shared by all browser keys. A failed upstream dial still counts.
A refusal sends `{"ok": false, "reason": …}` and closes 1008 before anything is dialled.
`{"ok": true}` comes only once the destination is connected. A binary frame before it closes 1002,
and frames are limited to 64 KiB. The relay holds at most 64 connections through the TLS,
WebSocket and AUTH steps. One address (for IPv6, one /64 network) can hold 32 of them, and the last
16 go only to addresses that hold none. It closes excess connections before starting a handshake.
Behind a reverse proxy every connection has the proxy's address, so 32 is the limit for all of them;
limit connections per client in the proxy.

### Behind Tailscale Serve

When the phone and the relay are in the same Tailnet, the relay needs no public address. Run it
with `listen = "127.0.0.1:8443"`, without the TLS lines, and with the machine's Tailnet name as
`url = "wss://<machine>.<tailnet>.ts.net/"`, then publish it inside the Tailnet:

```sh
tailscale serve --bg 8443
```

## A machine behind NAT

On the machine, or a computer on its network, create a key for the connector and run it:

```sh
farseed-relay keygen --out /etc/farseed-relay/agent.key   # prints the public key; mode 0600
farseed-relay agent --relay wss://relay.example.org/ --key-file /etc/farseed-relay/agent.key \
  --target home-lab:22 --local 127.0.0.1:22
```

Add the printed key under `[[agent]]` with the target it may hold. The connector dials out only:
the machine needs no open port. It authenticates with its own key, holds `home-lab:22` while
connected, and reconnects with a back-off if the relay goes away, including when it vanishes without
closing the connection. If the relay refuses it, the log says what to change. For each session the relay offers,
it connects to `--local` first, then opens a data connection signed for that session. The key can
come from `FARSEED_RELAY_KEY_HEX` instead of a file; it is never printed or logged. Use
`--ca-file <pem>` when the relay's certificate is not in the system bundle (`SSL_CERT_FILE` is read
too). `farseed-relay pubkey --key-file <path>` prints a key file's public key again.

Pair the machine with the relay in its pairing code:

```sh
sh pair-machine.sh --authorize '<this phone’s line>' --relay wss://relay.example.org/ --target home-lab:22
```

The code fills the page's host, port, user, host-key fingerprint and relay. Run the command on the
machine itself, as the login Farseed will use, so the fingerprint comes from its own host key file.
It also prints the matching `farseed-relay agent` command. In the page, **Behind home Wi-Fi / NAT**
builds the whole command for you, with the download of the pinned script and its SHA-256 check.
The phone's `[[client]]` entry is under **Relay access for this phone** on the same screen.
`sh pair-machine.sh --check --relay wss://relay.example.org/ --target home-lab:22` changes nothing
and checks the server's side, including the TLS connection to the relay and its clock.

## A rented server

A server rented in the app gets its address only when the provider hands it over, after payment and
readiness, so your relay learns it then. On the server's work screen in the app, read the phone's
**Relay AUTH public key** (under **Public keys & access**, and on the payment screen) and the
server's address (**Connection details**: "Connect to 198.51.100.20 on port 22"). Add both to
`relay.toml`: the address to this phone's `[[client]]` entry, which you add if the phone has none
yet, and a route the relay dials itself:

```toml
[[client]]
pubkey = "<the phone's relay AUTH public key>"
destinations = ["198.51.100.20:22"]   # add to the list if the entry already exists

[[direct]]
target = "198.51.100.20:22"
```

Then check the file and restart the relay:

```sh
sudo -u farseed-relay farseed-relay check-config --config /etc/farseed-relay/relay.toml &&
  sudo systemctl restart farseed-relay
```

With Docker Compose: `docker compose run --rm relay-check && docker compose restart relay`. The app
goes on with setup once the relay lets the phone through; until then it names what the relay
refused and offers the entry to copy. A deployment that sets `relay_key`
in `poc-defaults.json` gives every phone the same relay key, so its one `[[client]]` entry is the
one to extend.

## When the page can't connect

[Troubleshooting](troubleshooting.md) lists every failure the page names, with its cause and next step.

| The page says | Check |
| --- | --- |
| Relay unreachable | Open the relay check it links to. `ok` means the relay works. A certificate warning means the certificate expired or isn't trusted. Anything else means `farseed-relay serve` is stopped or the address is wrong. |
| Server offline | `farseed-relay agent` runs on the home machine with the same `--target`, and the browser's key lists that destination. |
| SSH not answering | `sshd` runs, and the connector's `--local` points at it. |
| Relay access needed | The browser's relay AUTH public key is under `[[client]]`, and the phone's clock is right. |
| Sign-in refused | The page's SSH line is in the login's `authorized_keys`. |
| Check fingerprint | The machine presented another host key. Pair it again only if you know why it changed. |
