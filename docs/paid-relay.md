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
   If the page reloads or the request fails before you see the invoice, come back to the same
   relay in the same vault and press **Check relay again** if the page offers it. An invoice that
   can still be paid is shown again. Buy only if the page offers a new purchase.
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
at the pinned specification supplies the URL and operator. It contains:

```toml
url = "wss://relay.farseed.galtland.io/"
operator = "Galtland"
```

Galtland operates this relay. When the status check gets no usable answer, the page says so,
hides the purchase controls for that relay, and lets the user choose their own relay. When
the relay answers that its sales are off or paused, the page says that instead. The
publisher profile covers SSH over IPv4 (TCP/22). Use a relay with the required coverage for
another port or IPv6.

Use a canonical lowercase `wss://` origin with a final slash. A nondefault port is
optional. The origin cannot include credentials, a path beyond the root slash, a query
or a fragment. The operator name must be nonempty and fit the paid terms.

Run `scripts/build-web.sh served` to build with the locator. The build reports its inclusion.
The trust display uses the compiled
operator name and identifies the address as compiled into the build (`TRU-A2`). A domain
move requires a new build. If the old domain stops serving the relay, older builds lose
access to the project default until replaced. The fixed locator has no signed continuity
or withdrawal.

## Operate a paid relay

The program that sells passes is developed in
[paid-tcp-relay](https://github.com/douglaz/paid-tcp-relay), with its protocol, and the relay
that this build names runs it. Its guide,
[Operating the relay](https://github.com/douglaz/paid-tcp-relay/blob/main/docs/operating-the-relay.md),
covers the build, the Lightning node, configuration, operator commands, and backup and restore.

The `farseed-relay` binary of this repository can still sell passes (`packaging/relay/paid.toml.example`,
the `relay-image` and `relay-resolver-image` flake outputs), but that part is no longer developed. Use
it only to keep a relay running until it moves. Its commands, configuration and restore procedure
differ from those in the guide above and are described in
[its last guide](https://github.com/douglaz/farseed/blob/c860a1dc59b2722f5a11c90aa883be600b7c0036/docs/paid-relay.md#operator-setup). For your own relay without passes, `farseed-relay` stays the program to use: see
[run your own relay](open-relay.md).

## Web image

Build the image that serves the app from the pinned flake.

```sh
nix build --no-link "git+file://$PWD?submodules=1#web-image"
```

It uses UID and GID 65532 and serves the static bundle on port 8080 behind the web HTTPS edge. Run
it with a read-only root filesystem, no added capabilities and no writable mount. Its headers
include the served content security policy, and its server keeps no access log.
