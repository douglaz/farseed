// HTTP fronts for a local provider lab (docs/local-provider-lab.md): a local LNVPS on regtest, a local
// model server, and any HTTPS service that checks its server name. Each front listens on loopback;
// put `tailscale serve` or another private HTTPS proxy before it, because Farseed accepts only HTTPS.
// Usage: node scripts/lab-fronts.mjs <config.json>
//   {"state": "<folder for the throwaway key, invoices.jsonl and turns.jsonl>",
//    "fronts": [{"kind": "lnvps", "listen": 8792, "upstream": "http://127.0.0.1:18000", "pay": ["sh", "pay.sh"]},
//               {"kind": "model", "listen": 8793, "upstream": "http://127.0.0.1:18090"},
//               {"kind": "web", "listen": 8791, "upstream": "https://127.0.0.1:18443", "servername": "app.example.org", "ca": "lab-ca.pem"}]}
// "pay" is the command that settles a regtest invoice, given as its last argument.
import {execFile} from 'node:child_process';
import {createHash, randomBytes} from 'node:crypto';
import {appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync} from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import {join} from 'node:path';
import {reencode} from './lab-invoice.mjs';

const config = JSON.parse(readFileSync(process.argv[2], 'utf8'));
mkdirSync(config.state, {recursive: true, mode: 0o700});
const file = name => join(config.state, name);
if (!existsSync(file('invoice.key'))) writeFileSync(file('invoice.key'), randomBytes(32).toString('hex'), {mode: 0o600});
const secret = Buffer.from(readFileSync(file('invoice.key'), 'utf8').trim(), 'hex');
const invoices = new Map(); // what the page shows -> the regtest invoice behind it
if (existsSync(file('invoices.jsonl'))) {
  for (const line of readFileSync(file('invoices.jsonl'), 'utf8').split('\n').filter(Boolean)) {
    const {shown, regtest} = JSON.parse(line);
    invoices.set(shown, regtest);
  }
}
function shown(regtest) {
  const made = reencode(regtest, secret);
  if (!invoices.has(made)) {
    invoices.set(made, regtest);
    appendFileSync(file('invoices.jsonl'), JSON.stringify({at: new Date().toISOString(), shown: made, regtest}) + '\n');
  }
  return made;
}

const body = async stream => { const parts = []; for await (const part of stream) parts.push(part); return Buffer.concat(parts); };
const hop = ['connection', 'keep-alive', 'transfer-encoding', 'content-length', 'upgrade'];
const passed = headers => Object.fromEntries(Object.entries(headers).filter(([name]) => !hop.includes(name)));

function send(front, req, headers, payload) {
  const url = new URL(front.upstream);
  return new Promise((done, fail) => {
    const out = (url.protocol === 'https:' ? https : http).request({host: url.hostname, port: url.port, method: req.method, path: req.url,
      headers: {...headers, 'content-length': payload.length}, servername: front.servername, ca: front.authority}, done);
    out.on('error', fail);
    out.end(payload);
  });
}

// LNVPS sends its own CORS headers and checks the signed URL's path, so both pass through unchanged.
async function lnvps(front, req, res) {
  if (req.url === '/lab/pay') return payPage(front, req, res);
  const payload = await body(req);
  const reply = await send(front, req, {...passed(req.headers), 'accept-encoding': 'identity'}, payload);
  const text = (await body(reply)).toString('utf8').replace(/lnbcrt[0-9a-z]+/g, shown);
  res.writeHead(reply.statusCode, {...passed(reply.headers), 'content-length': Buffer.byteLength(text)}).end(text);
}

// The stand-in for a wallet: the newest invoices, each with a button that pays the regtest original.
async function payPage(front, req, res) {
  let note = '';
  if (req.method === 'POST') {
    // Only this page's own form may pay.
    if (req.headers['sec-fetch-site'] !== 'same-origin') return res.writeHead(403).end();
    const regtest = invoices.get(new URLSearchParams((await body(req)).toString()).get('invoice'));
    if (!regtest) return res.writeHead(404).end();
    note = await new Promise(done => execFile(front.pay[0], [...front.pay.slice(1), regtest], {timeout: 60000},
      (error, stdout) => done(error ? 'The payment command failed.' : `Payment: ${JSON.parse(stdout).status}`)));
  }
  const rows = [...invoices.keys()].slice(-5).reverse().map(invoice => `<form method="post"><p>${invoice.slice(0, 24)}…${invoice.slice(-12)}</p>` +
    `<button name="invoice" value="${invoice}">Pay with test money</button></form>`).join('');
  res.writeHead(200, {'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store'})
    .end(`<!doctype html><meta name="viewport" content="width=device-width"><title>Lab wallet</title><h1>Lab wallet</h1><p>${note}</p>${rows || '<p>No invoice yet.</p>'}`);
}

// A model server usually sends no CORS headers. The key typed into Farseed is dropped here: the local
// server needs none. One line per turn records its time, size, token counts and a short hash of the key,
// which tells journeys with different made-up keys apart.
async function model(front, req, res) {
  const cors = {'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, POST',
    'access-control-allow-headers': req.headers['access-control-request-headers'] ?? '*', 'access-control-max-age': '600'};
  if (req.method === 'OPTIONS') return res.writeHead(204, cors).end();
  const payload = await body(req);
  const {authorization, origin, referer, host, ...headers} = passed(req.headers); // Node names the upstream as the host
  const started = Date.now();
  const reply = await send(front, req, {...headers, 'accept-encoding': 'identity'}, payload);
  const answer = await body(reply);
  res.writeHead(reply.statusCode, {...passed(reply.headers), ...cors, 'content-length': answer.length}).end(answer);
  if (req.method !== 'POST') return;
  const turn = {at: new Date(started).toISOString(), key: createHash('sha256').update(authorization ?? '').digest('hex').slice(0, 8), ms: Date.now() - started, status: reply.statusCode, sent: payload.length};
  try {
    const {usage, choices} = JSON.parse(answer);
    Object.assign(turn, {prompt: usage?.prompt_tokens, completion: usage?.completion_tokens, finish: choices?.[0]?.finish_reason,
      calls: choices?.[0]?.message?.tool_calls?.map(call => call.function?.name)});
  } catch { turn.unreadable = true; }
  appendFileSync(file('turns.jsonl'), JSON.stringify(turn) + '\n');
  if (config.transcripts) appendFileSync(file('transcripts.jsonl'), JSON.stringify({at: turn.at, request: payload.toString(), reply: answer.toString()}) + '\n');
}

async function web(front, req, res) {
  const reply = await send(front, req, passed(req.headers), await body(req));
  res.writeHead(reply.statusCode, passed(reply.headers));
  reply.pipe(res);
}

// WebSocket upgrades, for the relay behind the app's own web server.
function upgrade(front, req, socket, head) {
  const url = new URL(front.upstream);
  const out = (url.protocol === 'https:' ? https : http).request({host: url.hostname, port: url.port, path: req.url, headers: req.headers,
    servername: front.servername, ca: front.authority});
  out.on('upgrade', (reply, other, rest) => {
    socket.write(`HTTP/1.1 101 Switching Protocols\r\n${Object.entries(reply.headers).map(([k, v]) => `${k}: ${v}`).join('\r\n')}\r\n\r\n`);
    other.write(head);
    socket.write(rest);
    other.pipe(socket).pipe(other);
    for (const [one, two] of [[socket, other], [other, socket]]) { one.on('error', () => two.destroy()); one.on('close', () => two.destroy()); }
  });
  out.on('response', reply => socket.end(`HTTP/1.1 ${reply.statusCode} Refused\r\n\r\n`));
  out.on('error', () => socket.destroy());
  out.end();
}

const kinds = {lnvps, model, web};
for (const front of config.fronts) {
  if (front.ca) front.authority = readFileSync(front.ca);
  const server = http.createServer((req, res) => kinds[front.kind](front, req, res).catch(error => {
    console.error(`${front.kind}: ${req.method} ${req.url.split('?')[0]}: ${error.code ?? error.message}`);
    if (!res.headersSent) res.writeHead(502);
    res.end();
  }));
  server.requestTimeout = 0;
  if (front.kind === 'web') server.on('upgrade', (req, socket, head) => upgrade(front, req, socket, head));
  server.listen(front.listen, '127.0.0.1', () => console.log(`${front.kind} on 127.0.0.1:${front.listen} -> ${front.upstream}`));
}
