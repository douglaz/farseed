# Paid relay for renting

Farseed uses a relay for the browser’s SSH connection. A paid pass covers up to four public
hosts, on any port. The relay operator sees which key reaches which machines and when,
and can correlate purchases by their destination sets. The provider supplies the host key.
The relay cannot vouch for that key or see inside the pinned SSH session.

The project route is best effort. There is no uptime or permanence guarantee. This build
has no pinned publisher discovery key or starting set, so it cannot verify a project
announcement. It will not guess a relay address. Use **Another paid relay** with an
operator you know or [run your own relay](open-relay.md). A relay cannot manage its own
host. Keep an independent working route for that machine.

## Rent with a paid operator

1. In the order review choose **Another paid relay** and enter the operator’s secure
   WebSocket origin, including the final slash. Check the operator, price, duration
   and host count. **Buy relay pass** requests a Lightning invoice. Verify the amount
   in your wallet. The relay and server have separate invoices.
2. Wait for the relay to confirm payment. Order the server and pay the provider.
   This authorizes Farseed to record the address the provider hands over on that pass.
   A private address or a missing host pin stops setup.
3. Keep the twelve words and export a fresh server list after handover. The list
   carries the pass index, public key and operator origin. Restore uses both backups.
   The relay holds the pass. Losing its records cannot be repaired with the words.

A vault currently supports one relay identity. Use a fresh vault for a first paid
purchase. Switching a paid pass to another operator, renewing it, and replacing
an exhausted or revoked pass in the same vault are unavailable.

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
