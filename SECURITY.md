# Security

## The claim, in plain words

Farseed lets a phone browser set up and maintain Linux servers with an inference model doing the
typing and you approving the proposed work. What it claims (from `spec/04-security-model.md`,
`SEC-CLAIM`):

- **A session reaches only the servers you bound to it,** through anything Farseed controls. Each
  server's SSH host key is pinned and checked on every connection; an unknown or changed key is
  refused, never trusted on first use.
- **The model's reach is stated, not hidden.** It is the servers it has worked on, plus any
  account access you approved for its session, plus any application secret placed on those
  servers. All three appear on screen until revoked or rotated.
- **The worker holds your vault keys.** The seed, server keys, session AI keys and credit tokens
  stay in the browser vault and worker. The AI key you give Hermes is the exception: it is stored on
  that server. Credentials you enter go to the worker for use. It
  sends authorization only to the intended endpoints and withholds held values from page output.
  The assembled app content is checked again before it is shown.
- **You approve pairings and changes.** Health and verification checks can run automatically.
  A previously approved task can resume after unlock.
  When a reply is lost, Farseed checks the recorded outcome before it permits another action.

What it does not claim: that the model is honest. A malicious model owns the server it just
configured, and nothing here notices. Use a model you trust with root on that server.

## What a relay can and cannot see

A phone browser cannot open a raw connection to a server, so traffic passes through a relay you
run (`farseed-relay`, `docs/install.md`).

- **It sees:** which browser key connects, which server and port it reaches, by which route
  (direct or through a connector), when it starts and ends, and how many bytes pass each way. Its
  audit log records exactly these facts.
- **It cannot see:** anything inside the SSH session. Encryption runs end to end between the
  browser's worker and the server, and the browser checks the server's pinned host key, so a relay
  cannot read commands or output, or stand in for a server.
- **It decides:** only allowlisted browser keys and destinations get through. A relay can refuse
  or drop a connection; it cannot change what is sent without breaking the session.

## Known limits

The release notes list the known limits (`docs/release-notes-1.1.md`), and the table in
`docs/release-notes-1.0.md` rules on every open P0 and P1 item. In short:

- Output protection matches exact copies of held values. Encoded or transformed copies are
  outside its coverage. The assembled-content check returns a yes/no result to page script,
  which can confirm a guessed value if that script is compromised.
- A browser can repeat a request by itself when a reused HTTP/1.1 connection drops before any
  reply. This can bill one extra inference turn or repeat a provider request while renting
  (preview).
- Built-in credit lives only in one browser's vault, and the app cannot refund or withdraw it.
- The app's page is served by whoever hosts it. Host it yourself from a checked build
  (`SHA256SUMS`), with the content policy sent as a response header (`packaging/`).
- Browser support is Android Chrome and desktop Chromium; iOS Safari and Firefox are not yet
  verified.

## Dependencies

`Cargo.lock` pins every crate. CI scans it against a pinned snapshot of the RustSec advisory
database (`scripts/check-advisories.py`); the scan runs offline, so a result always names the
snapshot it used. Farseed currently carries one exception in `scripts/advisory-ignore.txt`, which
requires a breaking library upgrade to remove:

- `RUSTSEC-2026-0387`: timing differences in `crypto-bigint`, here version 0.5.5 under `k256` 0.13.
  Farseed signs the relay's challenge and the provider's requests through it, and a relay or
  provider can time those replies, so the path was checked in the source and in the built files. No
  secret reaches the code the advisory fixed: the branching subtraction was written for a later
  version, and the zero counting, division and Montgomery code is never called. In the built relay
  binaries and web module, the arithmetic behind these signatures takes the same branches for every
  valid key. How each browser compiles the module was not examined. The copy that SSH uses is fixed.

## Reporting a problem

Please report a vulnerability privately through the repository's security advisory form
("Report a vulnerability" on the Security tab), not in a public issue. Include what you saw,
how to reproduce it and which build (`farseed-relay --version`, or the `SHA256SUMS` of the app
you served). Published fixes are recorded in `CHANGELOG.md`.
