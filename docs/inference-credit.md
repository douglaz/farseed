# Inference credit in the PoC

After recording the local seed backup, the primary inference path is browser-held credit.
Choose 100–5,000 sat (default 1,000) and press **Get an invoice**. The worker creates an account,
commits its credit id and Default key together in the existing encrypted journal, and only then
reads a fresh balance and requests an invoice. Both account values enter the shared credential
filter after that commit, and again during every replay before the store becomes writable.
No later record, page projection, prompt, command or evidence may carry those values. Secret
holders, event fields and decoded/serialized temporary buffers clear on drop, best effort in a
browser. Fixture procured inference retains its separate account record and protocol.

This credit is kept only in this browser's encrypted store. If the store is lost, the credit is
lost. There is no export, migration or reset-store control. The earlier statement that an account
credential never enters the browser or a test does not apply to this path. The session key is
memory-only, used only by harness code, registered with the filter on receipt, and never journaled
or sent to the page. The Default key is never used for inference.

Pending, unknown, expired-unpaid and abandoned credit invoices display their amount,
**Open in wallet**, **Copy** and minutes left. Paid and seen credit invoices display only their
amount and status. The account-wide **Check now** remains available.
The wallet link uses its saved `lightning:` invoice, never a checkout URL. Invoices are paid
externally under ARC-30/ADR-0014. The page holds no wallet, spends nothing, never enables
automatic top-up and makes no NWC connection.

While visible and unlocked, pending credit invoices are read every five seconds until their
expiry plus 60 seconds. Unlock and visibility return re-read the saved invoice even outside
that automatic window. Manual checks remain available. Elapsed time never establishes unpaid.
Only a matching `Expired` status, numeric zero `amount_paid`, and a successful fresh balance
not above that invoice's baseline jointly permit **New invoice**. Earlier invoice history stays.
A balance above baseline on matching `Expired` is treated as paid. `Settled` before or after expiry
reads the balance; failure shows “Payment seen; balance not read yet.” and is retried. A successful
positive balance read is required before Start. Other failures, unknown statuses, identity
mismatches, `New` after expiry or malformed/nonzero paid amounts remain “Payment status unknown.”
and withhold a new invoice. A persistently unresolved invoice needs manual greenfield handling,
marking it abandoned while retaining the account; this page provides no clearing control.
`New` before expiry is pending only after a successful fresh balance read; a failed read is
unknown. Once a paid or expired-unpaid outcome is established, later failed reads or credit
consumption cannot erase that resolution or block further funding. Each refresh still reads
the current balance; failure withholds balance-dependent controls without rewriting history.

Balance is service-reported USD, represented as a finite binary float and rounded down to cents
for display. It establishes no exchange rate, local accounting or cap enforcement. A lost account
creation answer leaves no local account and can be retried; the unobserved account has no funds.
A lost invoice answer can be retried on the same account because no payable invoice was displayed.
An uncertain store append holds further credit dispatch until replay. Mutation presses serialize;
Lock, End and lifecycle generations fence stale sends, appends and actionable answers. A begun
append finishes whole. Every exchange has a 15-second timeout and a 256-KiB response bound.
Required refreshes and eligible automatic key work wait for an in-flight credit operation;
duplicate mutation presses report the existing operation rather than starting another.

The [standard setup](standard-setup.md) starts without credit, reads no balance and makes no key.
Credit pays only for work the AI does. The page gives no estimate of that: tasks differ too much for
one measured figure to hold.

Enter the goal before **Start session <machine>**. Start confirms this disclosure:

> Inference uses a key capped at 1 USD of your credit and valid 24 hours (requested limits, per key). A new key with the same limits is made after each Unlock or New key press, so a session can use more than 1 USD in total; your credit balance is the overall limit.

After an Unlock the key is made only when a task next needs inference, not at the Unlock itself.

The credit-backed Exposure records the original session and public endpoint/model atomically.
The worker commits a mint name before requesting a key, checks the returned 1 USD cap, null reset
period and expiry within 60 seconds, then commits the issuer id and limits. Names are `k` followed
by 24 lowercase hexadecimal characters drawn from 96 random bits: exactly 25 characters. Each
new mint uses fresh randomness and the store refuses a repeated name. Before a new mint it lists
keys including disabled ones, matches earlier committed names for that session and best-effort
deletes their issuer ids, including keys whose mint answers were lost. Returned unusable and late
keys are deleted best effort. End cannot be undone by cleanup failure. Unlock deletes no key of an
ended session by itself; a mint for a waiting task still cleans up its own session's earlier keys as
above. Once per Unlock the page reads the key list, following its pages, only while an ended
credit-backed session has a key before its cutoff. A failed first page or a failed later page that
leaves no matching keys is tried again when the page comes back from a freeze, when the operator
returns to it, or when it comes back online. If the read ends partway through the list, the page
says “The AI key list was incomplete. An AI key left over from an ended session may not be listed.”
It shows any listed keys that match those sessions' recorded names with a **Revoke** button.
A recorded returned expiry is the cutoff. Otherwise, the cutoff is the requested expiry plus
60 seconds. A press reads the list again and deletes each named key it still finds once.
An incomplete reread keeps every named key it omits on the line. When a delete answer is lost,
the result stays unknown and any further delete requires a press.
[ARC-31a](../spec/01-architecture.md) specifies session-end revocation and preserves uncertainty
about its outcome. [CNF-69](../spec/07-conformance.md) verifies revocation by refusal after close.

Lock, reload and worker loss clear session keys. Eligible interrupted work or Resume restores the
account automatically and mints when inference is next needed, retaining the same session,
binding, approvals, task budgets and job ids. Recorded work is collected first; no missing key
permits another launch of a possibly sent command. Ordinary hide/return preserves a held key; a
return mints only when resumed work next needs inference. Genuine approval and verification pauses remain explicit. **New key** requests fresh
limits after earlier-name cleanup. **Use your own inference endpoint instead** keeps the separate
memory-only typed-key path and its key re-entry behavior.
A failed mint withholds future inference with a retryable reason. It leaves recorded-job
collection, authorized command continuation and independent verification eligible, preserving
their task revisions and job identities. The next inference boundary pauses without consuming
a Request; explicit Resume or New key can retry. Existing approval and evidence pauses stay.
An unsubmitted goal draft survives ordinary renders and hide/return. Successful Start consumes
that draft, and Lock clears unsubmitted drafts; the original session's durable goal remains.

An internally recognized insufficient-credit refusal reads the balance first: below the request
minimum it says “Inference credit used up.”, and the task offers **Add AI credit** as its main
button; once the payment is seen the page returns to the task and it goes on. With credit left, the
refusal is the key's own limit: “This session's AI key reached its 1 USD limit.”, with **New key**
beside it, after which the task goes on.
An expired-key refusal says “This session's inference key expired.” Other 401/402/403/429 responses
say “The credit service refused this request.” Service error text, including account prefixes,
is never displayed. Add credit retains the same account.

## Deployment defaults

At boot the page reads `poc-defaults.json` from the same origin and directory as `index.html`.
The exact accepted object is:

```json
{
  "provider_origin": "https://provider.example.invalid",
  "relay_url": "wss://relay.example.invalid/",
  "chat_endpoint": "https://credit.example.invalid/v1/chat/completions",
  "model": "example-model",
  "topup_sat": 1000
}
```

All five fields are required. The optional `relay_key` is a 64-character lowercase hexadecimal
relay private key. The complete object validates
against the consuming fields' URL grammars before any field changes: literal `https://` provider
origin with no non-root path, `wss://` relay with a trailing slash and no dot segments, and a valid
HTTPS chat endpoint. Browser URL repair does not make a malformed spelling admissible.
The provider origin has no default. Missing or invalid settings leave new provider accounts
unavailable and show a Details notice. Existing accounts and purchases retain their recorded
origin. Relay, chat and model inputs start empty and the top-up starts at 1,000 sat.
The test build allows service requests only to `localhost`, IPv4 loopback (`127.0.0.0/8`),
or IPv6 loopback (`[::1]`).
The read runs while the worker loads and is bounded to three seconds and 16 KiB. The worker applies
deployment settings before opening the store. Defaults preserve edited fields and reviewed selections. No fresh
class answer is preselected. Origin/price and relay remain subject to review and explicit
approval. The file is ignored, never committed and never copied into `dist/served`; deployment
supplies it beside the deployed page and records it in its deployment hash manifest. No example
file lives under `www/`. The page CSP is unchanged.

A second server provider, one with a prepaid balance, is named by optional fields. All of the
first five are needed: `provisiond_origin` (an HTTPS origin), `provisiond_name` (its name on the
page, at most 60 characters), `provisiond_terms` (an HTTPS link), `provisiond_contact` (how a person
reaches it, at most 200 characters) and `provisiond_account` (the provider account whose sizes are
offered). `provisiond_headroom_sats` is what an order may cost above the expected price, 1,000 sat
without it. An origin that
is no HTTPS origin makes the whole file invalid, as the other addresses do. If another of the five
is missing or unusable, the page shows nothing of this provider and asks it nothing.

## Accepted specification departures

This lite path deliberately departs from **ARC-31a, ADR-0028, CNF-69, CNF-70 and STA-16**:

1. There is no reviewed pinned protocol profile. Service-reported USD uses binary floats and
   rounding down for display, rather than exact-decimal account units.
2. The fixed 1 USD cap and 24-hour lifetime are disclosed before and confirmed by Start.
   Limits are not editable and there is no choice-generation record. Returned limits are checked,
   but there is no issuer-clock contract, local expiry enforcement beyond the issuer's,
   aggregate accounting or in-flight accounting.
3. Account creation and top-up have no journaled SEC-12 intent. Mint records retain only
   non-secret names, issuer ids and limit metadata.
4. Fresh minting after Unlock or New key in the same session departs from the one-mint and
   no-replay-remint rules. Every key has a new 1 USD allowance and 24-hour expiry, so the account
   balance alone bounds session total. Earlier keys are revoked best effort; returned expiry
   is accepted within 60 seconds of the requested value.
5. End/re-mint revocation is best effort. CNF-69 refusal-after-close is not established when
   revocation fails; expiry still bounds that key.
6. No recorded top-up-off read required by CNF-70 is made. The page creates its account and
   never calls NWC endpoints.
7. A session key can request a payable invoice, differing from ADR-0028's earlier reading that
   it cannot attach funding. Service documentation requires the account credential to connect
   NWC; use of a session key for that was not tested and is not tested here.
8. The account credential is not exported in the recovery sheet (STA-16). Losing the store loses
   its credit, as the page explicitly says.
9. Every PoC inference request asks for zero-data-retention routing (`provider: {"zdr": true}`).
   The PoC does not verify which endpoint served a call; zero-data retention is requested only.
10. A complete 2xx reply whose JSON object has no `choices` array and has an `error` object
    with numeric code 502 and `metadata.error_type` equal to `provider_unavailable` permits
    up to five re-sends after waits of 1, 2, 4, 8 and 16 seconds. Each re-send repeats the
    first-send validation and uses the same journaled Request; these unserved re-sends carry
    no cost and are not counted as requests. The page shows a transient provider-busy message
    during each wait. A sixth busy answer pauses with the existing provider-unavailable reason.
    Lost, aborted or timed-out replies and all other failures are never retried. This is a
    bounded PoC exception to the previous no-retry behavior, not a departure from ARC-31a's
    lost/aborted-reply rule or STA-24's unresolved-intent rule: a complete busy refusal leaves
    no uncertain accepted work. It adds no cap, clock or accounting guarantees beyond the
    existing PoC path and its departures above.
11. The browser itself can send one AI request more than once. The page never repeats by itself
    a request whose reply was lost, aborted or timed out (ARC-31a and
    [the reopen decision](adr/0002-reopen-continues-first-sends-and-never-repeats-a-paid-send.md));
    its only automatic re-sends are the busy-reply re-sends of item 10. Chromium's
    network stack, however, re-sends a request on its own, POST bodies included. A reading of
    its source (`net/http/http_network_transaction.cc` and the HTTP/2 and QUIC files it calls,
    Chrome 158.0.8127.88) found the cases below. The list may not be complete, so treat any AI
    request, on any transport, as one the endpoint may receive more than once.
    - a "reused" connection closes or resets before any response headers, informational ones
      included, were received (`GetRetryReasonForIOError`, `ShouldResendRequest`). Chromium
      counts more than a connection an earlier request used: an idle preconnected HTTP/1.1
      socket, and an HTTP/2 connection that has received any frame (servers send SETTINGS
      first), also count (`HttpBasicState::IsConnectionReused`, `SpdySession::IsReused`). So
      even the first AI request on a connection can be re-sent. It repeats on each such
      connection that fails, up to 50 times;
    - before the final response headers, even after an informational response: an HTTP/2
      stream the server refused, a stream past the last accepted one on a GOAWAY with
      NO_ERROR, or a failed HTTP/2 ping. A failed ping says nothing about whether the server
      processed the request;
    - an HTTP/2 server's reset or GOAWAY demanding HTTP/1.1: Chromium drops the whole HTTP/2
      connection and re-sends, over HTTP/1.1, every request on it still waiting for its final
      headers, including ones the server may already have accepted;
    - on HTTP/3, a QUIC handshake failure or an eligible GOAWAY (also even after an
      informational response), or a QUIC protocol error before any response headers when
      Chromium can stop using that alternative route (or has already marked it broken); it then
      retries over another route without needing a reused connection.

    After the final response headers arrive, Chromium re-sends only on statuses that say the
    server did not process the request: a 408 on a reused HTTP/1.1 connection, or a 421
    Misdirected Request. A connection error while the response body is being read is not
    re-sent. Neither the page nor
    its worker can turn these re-sends off: Fetch has no per-request switch for them. When the
    server had already accepted an earlier copy, the endpoint receives the request again and may
    charge for each copy. The task records one request (`task.requests` is unchanged), so the page
    cannot see or count the extra copies. An earlier fixture run showed it: the loopback stand-in
    received one more request than the task recorded after it closed a reused keep-alive
    connection without replying. The credit service named in this repository's templates
    negotiated HTTP/1.1 with a browser-style TLS offer on 2026-12-07, and its public documentation
    names no client request id that drops duplicates (its published request id identifies a
    request for support only). The page therefore sends no idempotency key. A fresh local
    reproduction was not run for this note: the investigation was closed at its recorded source
    and provider findings before the reproduction ran. Tracked as twr-g5tf6, which stays open at
    P1.

The ADR-0042 provider-account departure remains unchanged. Fixture results establish no live
service or phone readiness, and this branch claims no specification conformance.

The PoC claims none of the spec's cap and expiry guarantees for this path. This path replaces the deferral of in-app inference funding and minting for this path only.
