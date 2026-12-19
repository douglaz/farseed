# Security

## The claim, in plain words

Farseed lets a phone browser set up and maintain Linux servers with an inference model doing the
typing and you approving each step. What it claims (from `spec/04-security-model.md`,
`SEC-CLAIM`):

- **A session reaches only the servers you bound to it,** through anything Farseed controls. Each
  server's SSH host key is pinned and checked on every connection; an unknown or changed key is
  refused, never trusted on first use.
- **The model's reach is stated, not hidden.** It is the servers it has worked on, plus any
  account access you approved for its session, plus any application secret placed on those
  servers. All three appear on screen until revoked or rotated.
- **Your keys stay in the worker.** The seed, server keys, inference keys and credit tokens live in
  an encrypted vault inside the browser's worker. They never reach the page's script, the relay or
  the model. Shown output is checked for exact copies of held values before it leaves the worker,
  and the assembled page is checked again as a whole.
- **Nothing runs without a tap.** Every spend, pairing and change needs your approval; a lost
  reply never turns into a second server or a second run of a command by the app itself.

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

The release notes list every accepted limit with its tracker item (`docs/release-notes-1.0.md`).
In short:

- Output protection matches exact copies of held values, not encoded or transformed ones. The
  whole-page check runs after drawing, so such a value can be visible for a moment before it is
  hidden.
- A browser can repeat a request by itself when a reused HTTP/1.1 connection drops before any
  reply: at most one extra inference turn, or a repeated provider request while renting (preview).
- The app's page is served by whoever hosts it. Host it yourself from a checked build
  (`SHA256SUMS`), with the content policy sent as a response header (`packaging/`).
- Browser support is Android Chrome and desktop Chromium; iOS Safari and Firefox are not yet
  verified.

## Dependencies

`Cargo.lock` pins every crate. CI scans it against a pinned snapshot of the RustSec advisory
database (`scripts/check-advisories.py`); the scan runs offline, so a result always names the
snapshot it used.

## Reporting a problem

Please report a vulnerability privately through the repository's security advisory form
("Report a vulnerability" on the Security tab), not in a public issue. Include what you saw,
how to reproduce it and which build (`farseed-relay --version`, or the `SHA256SUMS` of the app
you served). You will get an answer there; fixes are released as a new version with a note in
`CHANGELOG.md`.
