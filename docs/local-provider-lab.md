# A local provider lab

This lab lets you rent, pay for, set up and delete servers through the real app without spending
anything. It runs on your own machines: LNVPS on a regtest Lightning network, a model server you
host yourself, and the release files served from a disposable host. Nothing in Farseed changes for
it. The app still accepts only HTTPS origins and `lnbc` invoices, its content policy stays as it is,
and every server is still pinned by its host key.

Use regtest, throwaway keys and disposable servers only. Never point the lab at a real provider, a
real wallet or a paid model.

## What you need

- A Linux machine that can run nested virtual machines, for LNVPS, its regtest `bitcoind` and two
  LND nodes, and the servers it rents. LNVPS needs at least one on-chain payment method in its
  database, or its API exits at start.
- A model server with an OpenAI-style chat completions endpoint that supports tool calls.
- Node 22 or later, and Chromium for the phone-size browser.
- A private HTTPS name for each front, for example from `tailscale serve`. Keep every front off the
  public internet.

## The three scripts

`scripts/lab-invoice.mjs` turns a regtest invoice (`lnbcrt…`) into an `lnbc…` invoice. The amount,
payment hash, times and description are kept as they were. It signs with a throwaway key, so the
new invoice names a node that does not exist and no real wallet can pay it. The lab pays the
original regtest invoice instead. `node --test scripts/lab-invoice.test.mjs` checks it.

`scripts/lab-fronts.mjs` starts small HTTP fronts on loopback, from a JSON file:

```json
{"state": "/path/to/lab-state",
 "transcripts": false,
 "fronts": [
   {"kind": "lnvps", "listen": 8792, "upstream": "http://127.0.0.1:18000", "pay": ["sh", "pay-regtest.sh"]},
   {"kind": "model", "listen": 8793, "upstream": "http://127.0.0.1:18090"},
   {"kind": "web", "listen": 8791, "upstream": "https://127.0.0.1:18443",
    "servername": "app.example.org", "ca": "lab-ca.pem"}]}
```

- `lnvps` passes requests to LNVPS unchanged, because LNVPS checks the signed URL's path and sends
  its own CORS headers. It rewrites every regtest invoice in the replies and records each pair in
  `invoices.jsonl`. `/lab/pay` on this front is a stand-in wallet page: it lists the five newest
  invoices, each with a button that pays it by running the `pay` command with the regtest invoice.
  It accepts a payment only from its own form (a same-origin POST).
- `model` adds CORS for the app, drops the browser's `Authorization` header and names the upstream
  in `Host`. A model server that checks `Host` against DNS rebinding then accepts it. Each turn goes
  to `turns.jsonl` with its time, duration, token counts, the tool it called and a short hash of the
  key, so each journey can use its own made-up key and be counted apart. With `"transcripts": true`
  it also writes each request and reply to `transcripts.jsonl`. These can hold server output, so
  keep the state folder private.
- `web` forwards HTTPS, WebSocket upgrades included, to a server that checks its own name. Use it
  for the app and the relay on a disposable host.

`scripts/lab-phone.mjs` holds one headless Chromium open at 390 by 844 with touch input. It listens
on a unix socket that runs posted JavaScript with a `phone` object: `open`, `reload`, `text`,
`screen`, `controls`, `tap`, `fill`, `wait`, `offline`, `shot`, `evaluate`, `call`, `log` and `close`.
`tap` and `fill` find controls by their visible words or by a selector, and tap only what is on top
of the screen. The socket is for the person who started it.

```sh
CHROME=/path/to/chromium node scripts/lab-phone.mjs /path/to/profile /run/user/$UID/phone.sock
curl -s --unix-socket /run/user/$UID/phone.sock http://phone/ \
  -d 'await phone.open("https://app.example.org/"); return phone.text()'
```

## Putting it together

1. Start LNVPS, `bitcoind` and the two LND nodes on regtest, and open a channel from the paying
   node to the one LNVPS uses.
2. Check the provider without Farseed: order a machine, read the invoice through the `lnvps` front,
   pay it, wait for the machine to run, sign in with SSH using the key you registered, then delete
   it.
3. Serve the release files from a disposable host, following `docs/install.md`, with the app at
   your private HTTPS name. Put `poc-defaults.json` beside the app with `provider_origin`,
   `relay_url`, `chat_endpoint`, `model` and `topup_sat`. Renting needs that file.
4. Rented servers live on the lab's network. Your relay reaches one only after its operator adds
   the phone's relay key and the server's address to `relay.toml` and restarts the relay. The app
   shows the relay key on the payment screen and under **Public keys & access**, and the address
   under **Connection details**.
   If you resume the lab's guests from a saved state, sync the relay host's clock first. The relay
   refuses a phone's signed request whose time is more than `auth_skew_secs` (120 s by default) off
   its own, and the app then shows the server as not answering (twr-nvkq5). A guest can keep its
   old time even while its time service reports it as synchronized.
5. Check every result yourself over SSH as well. The app's verdict says what it checked, and that
   is the service and its TCP ports.

The lab's own record goes in a private folder outside the repository: addresses, keys, invoices and
transcripts.
