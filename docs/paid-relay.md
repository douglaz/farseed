# Paid relay for renting

Farseed uses a relay for the browser’s SSH connection. A paid pass covers up to four public
hosts, on any port. The relay operator sees which key reaches which machines and when,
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
3. Keep the twelve words and export a fresh server list after handover. The list
   carries the pass index, public key and operator origin. Restore uses both backups.
   The relay holds the pass. Losing its records cannot be repaired with the words.

A vault currently supports one relay identity. Use a fresh vault for a first paid
purchase.

## Renew or replace a pass

The home screen checks the saved pass on its own, whatever relay the order review shows.
It warns a week before the pass expires, and when it is out of destination slots,
expired or revoked. **Renew pass** buys a replacement pass under a new key while the
saved pass keeps working:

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
at the pinned specification is required. The `2f17fd0` bundle has neither file, so a build from
it selects no publisher default and is not a conforming publisher-default build. The loader still
builds it for local verification only, reporting the production locator absent (`twr-86ofq` in
`docs/release-notes-1.0.md`). When the file is present, the build reads it. The file contains two
strings.
For example, replace these illustrative values with the publisher's chosen endpoint and
the exact operator name served in the relay's paid terms.

```toml
url = "wss://relay.example/"
operator = "Example Relay Operator"
```

Use a canonical lowercase `wss://` origin with a final slash. A nondefault port is
optional. The origin cannot include credentials, a path beyond the root slash, a query
or a fragment. The operator name must be nonempty and fit the paid terms.

After pinning the specification that supplies the file, run `scripts/build-web.sh served`.
The build reports whether it includes the locator. The trust display uses the compiled
operator name and identifies the address as compiled into the build (`TRU-A2`). A domain
move requires a new build. If the old domain stops serving the relay, older builds lose
access to the project default until replaced. The fixed locator has no signed continuity
or withdrawal.

## Operator setup

Use the static relay binary and [paid configuration](../packaging/relay/paid.toml.example).
Give a single process a private persistent working directory and an empty, owner-only
`state` subdirectory. Never share the volume with another replica or copy it to reset
the dial limits. Protect the pass file as sensitive data. Restart refuses dials for
one full pacing window. A crash or storage loss can interrupt service.

Mount a browser-trusted full certificate chain, its owner-only private key, the LND
REST server certificate and a binary, owner-only macaroon limited to creating and
looking up invoices. The file must contain the exact LND REST certificate. If
LND rotates it, replace the configured pin before restarting the relay. Give
the node a dedicated HTTPS endpoint. Keep credentials
out of environment variables, images, shell arguments and logs. Set the public operator name, the price in
whole sats and the duration in seconds before offering a pass.

Supply `inventory.json` atomically from the hosting inventory. It contains
`valid_until` (Unix seconds), `own` (every workload, node, service and public
front-door address in both families) and `environment` (CIDR strings covering
pod and service pools, control plane, metadata and shared services). Both arrays
must be nonempty. Expired or unreadable inventory blocks registration and dials.
The file producer must establish completeness and refresh before changes.

Run `farseed-relay check-config --config paid.toml`, then
`farseed-relay serve --config paid.toml`. Probe `GET /healthz` through TLS for
listener liveness. Check invoice connectivity and inventory freshness separately.
The publisher profile requires a dedicated cluster workload, TLS passthrough,
an independent dual-stack egress policy and inspection of the running network.
Disable connection logs and traffic-derived metrics across ingress, resolvers,
nodes, collectors and backups. Document external observers. No deployment or
public-service conformance is established by local tests.

## Protocol

The dedicated listener serves `/v2/tcp/{host}/{port}`. Legacy client and connector
routes belong on a separate listener. The provisional HTTPS control exchange
(F2) uses `GET /pass` for terms and `POST /pass` for a signed kind-22242 event.
The three tags are the exact relay origin, challenge `pass-control-v1` and a
`pass` tag with operation `status`, `buy`, `record` or `revoke`. Buy adds
the compact terms JSON in lexical field order. Record adds the canonical host.
Operations are idempotent for one key. A pending purchase returns HTTP 402.
Only settlement reported by the configured node starts the clock. A pending
invoice cannot be revoked as a pass. Revocation is permanent and terminates active sessions. The control exchange never takes
a wallet preimage or a bearer token.
