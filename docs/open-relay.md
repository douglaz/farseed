# Self-host the relay

The page reaches a machine's SSH server through a relay: a WebSocket-to-TCP bridge. `farseed-relay`
is one you can run yourself. It is not an open proxy: it reaches only the destinations you list, for
the browser keys you list, and the SSH session inside it runs end to end between the page and the
machine's `sshd`. The page pins the machine's Ed25519 host key from its pairing code and refuses any
other key; the relay never sees the session's plaintext and cannot vouch for a host key.

Build it from this repository in the pinned shell:

```sh
cargo build --locked --release -p farseed-relay
```

## Run the relay

Write a configuration, for example `/etc/farseed-relay/relay.toml`:

```toml
url = "wss://relay.example.org/"     # the public URL; the page's relay field must equal it
listen = "0.0.0.0:443"
tls_cert = "/etc/farseed-relay/fullchain.pem"
tls_key = "/etc/farseed-relay/privkey.pem"
auth_skew_secs = 120                  # how far a signed AUTH's clock may be off, default 120
max_sessions_per_client = 16          # open sessions per browser key, default 16

[[client]]                            # one per browser
pubkey = "<the page's relay AUTH public key, 64 hex digits>"
destinations = ["203.0.113.7:22", "home-lab:22"]

[[direct]]                            # a machine the relay dials itself
target = "203.0.113.7:22"

[[agent]]                             # a reverse connector for a machine behind NAT
pubkey = "<the connector's public key>"
targets = ["home-lab:22"]
```

Then run `farseed-relay serve --config /etc/farseed-relay/relay.toml`. Without `tls_cert` and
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
WebSocket and AUTH steps. It closes excess connections before starting a handshake.

## A machine behind NAT

On the machine, or a computer on its network, create a key for the connector and run it:

```sh
farseed-relay keygen --out /etc/farseed-relay/agent.key   # prints the public key; mode 0600
farseed-relay agent --relay wss://relay.example.org/ --key-file /etc/farseed-relay/agent.key \
  --target home-lab:22 --local 127.0.0.1:22
```

Add the printed key under `[[agent]]` with the target it may hold. The connector dials out only:
the machine needs no open port. It authenticates with its own key, holds `home-lab:22` while
connected, and reconnects with a back-off if the relay goes away. For each session the relay offers,
it connects to `--local` first, then opens a data connection signed for that session. The key can
come from `FARSEED_RELAY_KEY_HEX` instead of a file; it is never printed or logged. Use
`--ca-file <pem>` when the relay's certificate is not in the system bundle (`SSL_CERT_FILE` is read
too). `farseed-relay pubkey --key-file <path>` prints a key file's public key again.

Pair the machine with the relay in its pairing code:

```sh
scripts/pair-machine.sh --host home-lab --port 22 --relay wss://relay.example.org/
```

The code fills the page's host, port, user, host-key fingerprint and relay. Run the command on the
machine itself, so the fingerprint comes from its own host key file.
