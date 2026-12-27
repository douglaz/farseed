# Paid relay for renting

Farseed uses a relay for the browser’s SSH connection. A paid pass covers up to four public
hosts. The cluster profile allows SSH on port 22 by default. The relay operator can see
which key reaches which machines and when,
and can correlate purchases by their destination sets. The provider supplies the host key.
The relay cannot vouch for that key or see inside the pinned SSH session.

The project relay is best effort, with no uptime or permanence guarantee. When the build
includes the project relay's address, the order review selects it and names its operator.
If the project relay is unavailable in your build, use **Another paid relay** with an
operator you know or [run your own relay](open-relay.md). Keep an independent working
route for the relay host, which it cannot manage itself.

## Rent with a paid operator

1. In the order review use **Farseed project** if available, or choose **Another paid
   relay** and enter its secure WebSocket origin, including the final slash. Check the
   operator, price, duration and host count. **Buy relay pass** requests a Lightning
   invoice. Verify the amount in your wallet. The relay and server have separate invoices.
2. Wait for the relay to confirm payment. Order the server and pay the provider.
   This authorizes Farseed to record the address the provider hands over on that pass.
   A private address or a missing host pin stops setup.
   Farseed asks the relay again until it confirms the address, also after a later order through
   another relay. Asking again costs nothing and takes no second slot.
3. Keep the twelve words and export a fresh server list after handover. The list
   carries the pass index, public key and operator origin. Restore uses both backups.
   The relay holds the pass. Losing its records cannot be repaired with the words.

A vault currently supports one relay identity. Use a fresh vault for a first paid
purchase.

## Renew or replace a pass

The home screen checks the saved pass on its own, whatever relay the order review shows.
It warns a week before the pass expires, and when it is out of destination slots,
expired or revoked. The review of an order shows the same warning. **Renew pass** buys a
replacement pass under a new key while the saved pass keeps working:

1. Review the replacement offer. It names the operator and origin, states what the
   operator sees, and lists the servers it will register. Approve them, then buy the
   pass. A pass bought directly renews at the same relay. Only a pass bought through
   the project route rolls over to a new project relay address in a newer build.
2. Pay the invoice in your wallet. Once the relay issues it, the renewal stays saved
   until the relay reports the pass paid, expired or revoked, or holds no invoice for
   it. Cancel is offered before the invoice exists and after such a report, never in
   between. The clock on your device does not end a renewal: a payment may still be
   settling when the invoice looks expired.
3. Farseed registers each server at its current address on the replacement pass. A
   server added after the purchase needs its own approval. A server re-paired since
   its registration is registered again. If the switch was refused, press **Retry**.
   The relay keeps a slot for every address it recorded, so a full replacement cannot
   take a re-paired server's new address. The page then says so and offers **Discard
   full replacement**, never while an invoice may be unpaid. Discarding gives up that
   payment. The saved pass is unchanged, and you can renew again.
4. The switch happens only after the relay reports the replacement active, just
   then, and every server still matches the address it was registered at. Every
   server moves to the new key and relay in one step.

Export a fresh server list after the switch. The old list carries the old pass, which
stops working when it expires. The home screen asks for the new export until you make it.

A server enrolled by hand on your own relay also uses the vault's relay key. Renewal
would change that key, so it is refused while such a server is saved. Remove or
re-pair that server first.

## Build with a fixed publisher relay

`CHN-19` requires a conforming build to select exactly one publisher-default mode: a fixed
publisher locator or publisher-signed relay discovery. In fixed mode, `bundle/relay-locator.toml`
at the pinned specification supplies the URL and operator. The `d4de080` pin contains:

```toml
url = "wss://relay.farseed.galtland.io/"
operator = "Galtland"
```

Galtland's relay is awaiting deployment. When the status check gets no usable answer, the
page says so, hides the purchase controls for that relay, and lets the user choose their own
relay. When the relay answers that its sales are off or paused, the page says that instead. The publisher profile covers SSH over IPv4 (TCP/22). Use a relay with
the required coverage for another port or IPv6.

Use a canonical lowercase `wss://` origin with a final slash. A nondefault port is
optional. The origin cannot include credentials, a path beyond the root slash, a query
or a fragment. The operator name must be nonempty and fit the paid terms.

Run `scripts/build-web.sh served` to build with the locator. The build reports its inclusion.
The trust display uses the compiled
operator name and identifies the address as compiled into the build (`TRU-A2`). A domain
move requires a new build. If the old domain stops serving the relay, older builds lose
access to the project default until replaced. The fixed locator has no signed continuity
or withdrawal.

## Operator setup

Use the static relay binary and [paid configuration](../packaging/relay/paid.toml.example).
The example offers four destinations for 5,000 sats over 30 days, under the operator
name Galtland. Start with `sales_enabled = false`. The switch is required. When sales
are off the page hides the purchase button and offers a retry. Existing passes and
settlement of pending invoices continue. Keep a single relay process and a private
persistent state directory. A restart refuses new dials for one full pacing window.

### Lightning and serving certificates

Mount a binary LND macaroon restricted to these exact gRPC methods.

- `/lnrpc.Lightning/AddInvoice`
- `/lnrpc.Lightning/LookupInvoice`
- `/lnrpc.Lightning/GetInfo`

Set `lnd_host` to a fixed IPv4 address, `lnd_port` to its gRPC port,
`lnd_service_range` to the enclosing Service CIDR, and `lnd_tls_server_name` to the
certificate name. Provide the exact LND gRPC leaf certificate as the pin and set
`expected_node_pubkey` to the intended node's compressed public key. The relay
checks the certificate, validity, name and TLS handshake before sending the macaroon.
It checks `GetInfo` on the same channel before an invoice operation. An unexpected
node identity stops the process. During an LND outage paid tunnels keep working
and new sales pause. On startup and recovery every pending invoice is looked up
before sales can open. A settled payment hash credits only one pass.

Mount a browser-trusted full certificate chain and an owner-only private key.
Keep both available under the configured paths. The relay checks for a changed pair
every five seconds and uses a usable pair for new TLS handshakes. Replacing the files
one at a time keeps the last usable pair during the gap. Existing tunnels continue.
The relay verifies the full chain against the system trust bundle or the bundle
specified by `SSL_CERT_FILE`. Use an explicit trust bundle for a private test CA.
Replace the LND pin and restart the relay when LND rotates its certificate.

The relay allows one purchase in progress per key in memory. It checks the
invoice hash, text and amount with LND and saves the quote before showing it.
If the attempt fails before that save, Retry checks the same key. Review the
terms and press Buy again. This also works after reloading the page or
restarting the relay. LND may have created an unseen invoice. Once a quote
is saved, retries recover that quote until it settles or is cancelled.

An empty or malformed node identity pauses sales, and so does an inventory file
that is missing, invalid or past its `valid_until`. An error looking up one
invoice leaves that quote pending and other buyers can still buy. The relay
retries every sweep and on status checks. It ignores cancellation with a
settlement date or any amount paid. If the verified node explicitly reports
an invoice missing, the relay waits until its BOLT11 lifetime has ended
before treating it as cancelled. It checks the encoded amount, payment hash
and checksum first. The buyer can then buy again. A timeout alone never
releases an invoice.

Only private readiness reports the count in `missing_invoices`. Investigate
those payment hashes in the owner-only `missing.json` in the state directory.
This file survives a restart and a new purchase. It is separate from the
pass ledger and its periodic copies. Preserve it separately during restore
to keep the investigation history.

### Destination and visitor policy

Supply `inventory.json` atomically. It contains `valid_until` in Unix seconds,
`own` with every workload, node, service and public front-door address, and
`environment` with CIDR strings for pod and service pools, control plane, metadata
and shared services. Include both address families and keep both arrays nonempty.
Invalid addresses or prefixes refuse startup. Missing, invalid or expired runtime
inventory blocks registration and dialing. The relay warns within 14 days of expiry.
The inventory producer establishes completeness and refreshes it before changes.

The relay checks every DNS result and dials a checked numeric IPv4 address.
Each pass may start one dial a second and 200 in 15 minutes to a registered
server. After 800 dials by all passes to one address in that time, only a pass
that started fewer than 20 there can start another.
A blocked answer prevents the dial even when there is an eligible IPv4 answer.
The relay carries no IPv6. The required `allowed_ports` list defaults to port 22
in the example. The relay always refuses TCP/53. A tunnel to TCP/53, to a port
outside `allowed_ports` or to an IPv6-only target is refused with `address`, which
means that this relay does not cover it, not that the port is closed. It excludes the configured LND address and whole
Service CIDR at registration and every dial, at every port.

Run the validating Unbound sidecar on the pod's loopback TCP/1053. The relay
sends only absolute A and AAAA questions to it, with no system resolver or
fallback. A registered destination given by address needs no lookup. LND
also needs no lookup. When a destination is recorded, an IPv6-only name returns
`ipv6-unavailable` and a DNS error returns `lookup-failed`, `resolver-unavailable`,
`resolver-timeout` or `dnssec-failed`, without copying resolver details. A tunnel
refuses the same cases with `address`. The lookup deadline is three seconds. Existing tunnels continue during a resolver
outage.

Unbound resolves recursively with query-name minimisation and DNSSEC validation.
DNS travels unencrypted. The name servers for each looked-up domain see a query
from the relay's address. The read-only image uses a static root trust anchor
from the pinned root data. Rebuild and roll the resolver image when the anchor
changes. Unbound returns private addresses intact so the relay can refuse a
whole answer that mixes eligible and forbidden addresses. The relay considers
records of the requested class and type along the queried name's CNAME chain,
up to eight aliases. Unbound keeps a bounded in-memory cache and has no query, reply,
validation-failure or statistics logging, remote control or cache dump.

Apply an independent workload-selecting egress barrier and verify it in both
families. The [example policy](../packaging/relay/egress-network-policy.yaml.example)
allows public UDP/53 and TCP/53 for recursion. Public DNS and the loopback
resolver are outside the independent tunnel-port barrier. The relay's own
port and address checks protect those routes at the application layer. The
single relay process also shares the pod's exact LND IPv4/TCP/port exception.
Reaching that port still requires the pinned TLS peer and the restricted
credential for invoice operations. Declare the exact exception, Service CIDR,
CNI and NAT behavior in deployment evidence. The exception is outside the
independent barrier.

TLS terminates in the relay. Behind a layer 4 front, set
`proxy_front_networks` to the front's pod network and apply the
[example ingress policy](../packaging/relay/ingress-network-policy.yaml.example)
with the actual namespace, pod selector and port. The front's pod IP can
change on restart. The policy admits only the selected front pods, and the
relay requires them to send PROXY v2. A direct connection from outside the
configured networks must begin with TLS. Forwarded IPv4 and IPv6 TCP
addresses are supported. The relay checks TLV lengths, rejects UNIX and
other families, and reads at most 528 bytes of header. The relay closes
`LOCAL` probes before charging a visitor. Use the loopback health listener
for readiness. Unspecified and front-local source addresses in a PROXY
header share one visitor quota across front pods. If the trusted front
sometimes loses the source address, a visitor may use two allowances, one
under the real address and one shared. The total cap still applies.
The same two-second deadline covers the header and receipt of the first TLS
byte.

The relay holds up to 128 inbound connections and at most 32 before authentication.
One address may hold up to 12 unauthenticated places, including during TLS.
While 24 or more places are held by known addresses, only an address that holds
none gets another.
While the relay waits for a header from a trusted front, the front's IP holds
the place. Once the relay knows the visitor IP, it charges that IP before
waiting for TLS. The concurrent limit tracks just the address and the number
of occupied places, and drops the entry as soon as the last place is freed.
A pass can hold eight tunnels, enough for two per registered server.

Every limit per visitor address counts an IPv6 /64 as one address. Each rate limit keeps
that address, a count and a deadline in memory only. Connection admission counts up to 240 connections
in 60 seconds from the first charged connection. The purchase limit counts
up to 10 new invoice attempts in ten minutes from the first charged attempt.
Refusals at the rate cap do not extend either window. Each table holds at most
8,192 addresses and drops its entry at the deadline even without more traffic.
These caps leave room for shared office or carrier addresses.

Payload bandwidth in both directions combined is capped at 512 KiB/s per
session and 8 MiB/s total, with up to one second of burst capacity. Eligible
sessions wait for shared bandwidth in arrival order so small frames cannot
keep passing a waiting large frame.

A quiet tunnel has no idle deadline or WebSocket ping schedule. On both
TCP sockets the kernel starts keepalive after 90 quiet seconds and sends up
to six unanswered probes 15 seconds apart. This allows about three minutes
for a peer to recover. Behind a TCP front, the relay probes the front and
the destination. The front must run keepalive on its own connection to the
phone and allow quiet connections. A pending write with no progress for
60 seconds ends the tunnel. Each partial socket write resets that bound.
Apply the 512 MiB workload memory limit at runtime.

Normal TCP EOF forwards any data already read before Close. A normal
WebSocket Close flushes the queued reply, including an empty Close if the
client sent one. Revocation, expiry and blocking discard queued payload. If
the relay cannot send a policy Close without also flushing queued payload,
it drops the connection.

### Health, abuse reports and copies

Run `farseed-relay check-config --config paid.toml` before
`farseed-relay serve --config paid.toml`. Public `GET /healthz` over TLS
answers liveness while an admission slot is available. At the connection cap
it gives no answer. Use the local listener for probes. `readiness_listen` must
be a loopback socket and serves
`GET /readyz` and `GET /healthz`. For a shell-free container probe use
`farseed-relay paid-health --config paid.toml --probe ready` or
`--probe live`. In the published image the program is `/bin/farseed-relay` in every
version; its store path can change with an update, so no probe may name that path.
Readiness tracks inventory, ledger and certificate usability
for paid traffic. It reports pending checks, sales, LND availability and
copy failures in the private answer. LND and copy failures do not remove
a usable relay from paid service.

From an interactive terminal under the relay account, run
`farseed-relay paid-admin --config paid.toml --action find` and enter the exact
recorded destination. The command lists matching pass public keys. It reads
the pass records and cannot tell whether or when a connection occurred.
Use `--action revoke` with a pass public key or `--action block` with a
canonical destination name or address. Both take effect immediately, end
affected tunnels and survive restart. Blocking an address also blocks new
DNS dials to it and ends tunnels using it. The command uses a private Unix
socket and prints results only to the terminal.

Mount `backup_dir` on a second volume with owner-only permissions. About
every five minutes the relay writes one consistent copy of passes and blocks.
It syncs the temporary file, publishes it by rename, syncs the directory and
keeps the eight newest copies. Copy failures appear in readiness details while
payments continue.

The relay refuses to start when `passes.json` or `blocked.json` is missing or
empty in its state directory while a kept copy holds such records or cannot be
read. An empty volume or a restore that left one file out therefore does not
replace the good copies. Restore the copy, or move an unreadable copy to another
place. To begin again without the old records, move all copies away first.

To restore, stop the single relay process. Keep the old volume for recovery.
Take the newest complete `ledger-*.json` from the copy volume and validate its
JSON. In a fresh owner-only state directory write its `passes` object to
`passes.json` and its `blocked` array to `blocked.json`, both with mode 0600.
Point the configuration at that directory and run the configuration check.
Before reopening sales, compare the copy with settlement and abuse decisions
made since it was written. Invoices present in the copy are looked up again.
Post-copy invoices, purchases, registrations, revocations and blocks may be
missing. Invoices absent from the copy cannot be credited automatically because
the pass association is gone. Restore any known revocations and blocks before
making the relay available.

The relay records passes, missing payment hashes and explicit destination blocks. Keep traffic logs
and traffic-derived metrics disabled across ingress, resolvers, nodes,
collectors and copies. Declare the operated path and outside observers before
publisher admission. Even for a matched route, a failed backend dial can
produce a timestamped error with the backend address but no visitor or
hostname. Check error logs as well as fallback HTTP access logs.

A port restriction and IPv4-only hosting change coverage
under `DST-2`, `DST-7` and `CHN-11`. Admission under `CNF-113` needs
evidence from the effective deployed path.

### Cluster images

Build the three local image archives from the pinned flake.

```sh
nix build --no-link .#relay-image
nix build --no-link .#relay-resolver-image
nix build --no-link "git+file://$PWD?submodules=1#web-image"
```

All images use UID and GID 65532. Run each with a read-only root filesystem
and no added capabilities. Mount the relay working directory at `/run/farseed`,
with configuration and serving files read-only, and mount its state and copy
directories read-write on their own volumes. Expose the relay's TLS listener
through L4. Keep the readiness listener inside the workload. Run the resolver
in the same pod with a 64 MiB memory limit and no writable mount.

Paid secret files may be owner-only or root-owned with mode 0440 and the relay's
effective group. Mount the serving certificate and key together in the same
projected volume directory so renewal switches its `..data` symlink atomically.
The relay reads the pair from one version. It retains the last usable pair if
the new version disappears, is incomplete or fails validation.

The web image
serves the static bundle on port 8080 behind the web HTTPS edge and needs no
writable mount. Its headers include the served content security policy, and its
server keeps no access log.

## Protocol

The dedicated listener serves `/v2/tcp/{host}/{port}`. Legacy client and connector
routes belong on a separate listener. The provisional HTTPS control exchange
(F2) uses the exact URLs `GET /pass` for terms and `POST /pass` for a signed
kind-22242 event. Pass, invoice and registration data travel in message bodies.
Keep those values out of HTTP paths and queries to the web app and `/pass`.
The tunnel path carries the destination inside the relay's own TLS.
The three tags are the exact relay origin, challenge `pass-control-v1` and a
`pass` tag with operation `status`, `buy`, `record` or `revoke`. Buy adds
the compact terms JSON in lexical field order. Record adds the canonical host.
Operations are idempotent for one key. A pending purchase returns HTTP 402.
Only settlement reported by the configured node starts the clock. A pending
invoice cannot be revoked as a pass. Revocation is permanent and terminates active sessions. The control exchange never takes
a wallet preimage or a bearer token.
