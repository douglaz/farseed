// What a static host has to send for the served bundle (docs/release-runbook.md), three ways: checks
// of a built directory, a loopback HTTPS host that sends the right headers, and a read-only
// inspection of any origin. The inspection only sends GET requests and never signs in or clicks.
//   node scripts/release-origin.mjs bundle DIR
//   node scripts/release-origin.mjs fixture DIR
//   node scripts/release-origin.mjs url https://HOST/PATH/ [--bundle DIR] [--ca-file PEM] [--allow-wildcard-cors]
import {spawnSync} from 'node:child_process';
import {createHash, X509Certificate} from 'node:crypto';
import {once} from 'node:events';
import {readFile, readdir} from 'node:fs/promises';
import {createServer, request} from 'node:https';
import {extname, join, relative} from 'node:path';
import {fileURLToPath} from 'node:url';
import {brotliDecompressSync, gunzipSync} from 'node:zlib';

// ARC-33, as www/index.html carries it and `tracer check-csp` requires it.
export const policy = "script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'self'; connect-src https: wss:";
const types = {'.html': ['text/html'], '.js': ['text/javascript', 'application/javascript'], '.css': ['text/css'],
  '.wasm': ['application/wasm'], '.svg': ['image/svg+xml'], '.webmanifest': ['application/manifest+json', 'application/json']};
const codings = [['br', '.br', brotliDecompressSync], ['gzip', '.gz', gunzipSync]];
const core = ['index.html', 'boot.js', 'worker.js', 'app.webmanifest', 'icon.svg', 'pkg/tau_web.js', 'pkg/tau_web_bg.wasm'];
const settings = 'poc-defaults.json';
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

// A policy as {directive: sorted sources}, and how it differs from ARC-33.
const directives = text => Object.fromEntries(text.split(';').map(part => part.trim().split(/\s+/)).filter(([name]) => name)
  .map(([name, ...sources]) => [name.toLowerCase(), sources.sort().join(' ')]));
export function policyProblem(text) {
  if (text?.includes(',')) return `more than one policy is sent: "${text}"`;
  const [found, wanted] = [directives(text ?? ''), directives(policy)];
  const names = [...new Set([...Object.keys(found), ...Object.keys(wanted)])].filter(name => found[name] !== wanted[name]);
  return names.length ? `the policy differs from ARC-33 in ${names.join(', ')}: "${text ?? ''}"` : null;
}

// What is wrong inside one file of the bundle, wherever its bytes came from.
function contentProblems(name, bytes) {
  const text = extname(name) === '.wasm' ? '' : bytes.toString();
  const problems = [];
  if (/serviceWorker/.test(text)) problems.push('registers or mentions a Service Worker, which can keep an old app alive after an update');
  if (name === 'index.html') {
    const meta = /<meta http-equiv="Content-Security-Policy" content="([^"]*)">/.exec(text);
    if (policyProblem(meta?.[1])) problems.push('in its <meta>, ' + policyProblem(meta?.[1]));
    if (meta && /<script/.test(text.slice(0, meta.index))) problems.push('a script comes before the policy');
    for (const tag of ['<link rel="manifest" href="app.webmanifest">', '<link rel="icon" href="icon.svg" type="image/svg+xml">',
      '<meta name="theme-color" content="#0b1511">']) {
      if (!text.includes(tag)) problems.push(`lacks ${tag}`);
    }
  } else if (name === 'app.webmanifest') {
    let manifest = {};
    try { manifest = JSON.parse(text); } catch { problems.push('is not JSON'); }
    const wanted = {name: 'Farseed', short_name: 'Farseed', start_url: './', scope: './', display: 'standalone'};
    for (const [field, value] of Object.entries(wanted)) {
      if (manifest?.[field] !== value) problems.push(`${field} is ${JSON.stringify(manifest?.[field])}, not ${JSON.stringify(value)}`);
    }
    for (const field of ['theme_color', 'background_color']) {
      if (!/^#[0-9a-f]{6}$/.test(manifest?.[field] ?? '')) problems.push(`${field} is not a colour`);
    }
    const icons = Array.isArray(manifest?.icons) ? manifest.icons : [];
    if (!icons.length || icons.some(icon => icon?.src !== 'icon.svg' || icon.type !== 'image/svg+xml')) problems.push('its icons are not icon.svg alone');
  } else if (name === 'icon.svg') {
    if (!text.startsWith('<svg xmlns="http://www.w3.org/2000/svg"')) problems.push('is not an SVG document');
    // Nothing that loads or runs: no link, image, style sheet, script or embedded page.
    const inside = text.replace('xmlns="http://www.w3.org/2000/svg"', '');
    if (/href|src=|url\(|@import|<script|<style|<foreignObject|<!|https?:|data:|\bon[a-z]+=/i.test(inside)) problems.push('refers to something outside itself');
  }
  return problems;
}

async function allFiles(directory) {
  const entries = await readdir(directory, {recursive: true, withFileTypes: true});
  return entries.filter(entry => entry.isFile()).map(entry => relative(directory, join(entry.parentPath, entry.name))).sort();
}

// The files a browser asks for by name: not the compressed sidecars, nor settings added at deployment.
export async function bundleFiles(directory) {
  return (await allFiles(directory)).filter(name => !codings.some(([, suffix]) => name.endsWith(suffix)) && name !== settings);
}

// A built directory: every file the page needs, each with sidecars that decode to it, and sound contents.
export async function checkBundle(directory) {
  const names = await bundleFiles(directory);
  const problems = core.filter(name => !names.includes(name)).map(name => `${name}: missing from ${directory}`);
  const files = [];
  for (const name of names) {
    const bytes = await readFile(join(directory, name));
    files.push({name, sha256: sha256(bytes), bytes: bytes.length});
    problems.push(...contentProblems(name, bytes).map(problem => `${name}: ${problem}`));
    if (!types[extname(name)]) { problems.push(`${name}: a file type the host rules do not cover`); continue; }
    for (const [coding, suffix, decode] of codings) {
      const decoded = await readFile(join(directory, name + suffix)).then(decode, () => null);
      if (!decoded?.equals(bytes)) problems.push(`${name}: its ${suffix} file is missing or does not decode to it (${coding})`);
    }
  }
  return {files, problems, notes: []};
}

// An ephemeral certificate for 127.0.0.1, so a loopback check keeps certificate validation on.
export function loopbackCertificate() {
  const made = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', '-'], {encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore']});
  if (made.status !== 0) throw Error('openssl could not create a loopback certificate');
  const key = made.stdout.match(/-----BEGIN PRIVATE KEY-----[\s\S]*?-----END PRIVATE KEY-----/)[0];
  const cert = made.stdout.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/)[0];
  const spki = new X509Certificate(cert).publicKey.export({type: 'spki', format: 'der'});
  return {key, cert, pin: createHash('sha256').update(spki).digest('base64')};
}

// The bundle on https://127.0.0.1:<port>/ with the headers the runbook asks a real host for.
// `alter(headers, name)` lets a check take one of them away.
export async function serveBundle(directory, tls, alter = headers => headers) {
  const [names, stored] = [new Set(await bundleFiles(directory)), new Set(await allFiles(directory))];
  const requests = [];
  const server = createServer({key: tls.key, cert: tls.cert}, async (req, res) => {
    try {
      const path = new URL(req.url, 'https://bundle.invalid').pathname;
      const name = path === '/' ? 'index.html' : path.slice(1);
      const found = ['GET', 'HEAD'].includes(req.method) && names.has(name);
      requests.push({path, status: found ? 200 : 404});
      if (!found) {
        res.writeHead(404, alter({'Content-Security-Policy': policy, 'Cache-Control': 'no-store'}, null)).end();
        return;
      }
      const plain = await readFile(join(directory, name));
      const accepted = String(req.headers['accept-encoding'] ?? '').split(',').map(value => value.trim().split(';')[0]);
      const [coding, suffix] = codings.find(([token, suffix]) => accepted.includes(token) && stored.has(name + suffix)) ?? [];
      const body = coding ? await readFile(join(directory, name + suffix)) : plain;
      const etag = `"${sha256(plain).slice(0, 32)}${coding ? '-' + coding : ''}"`;
      const headers = alter({'Content-Type': types[extname(name)]?.[0] ?? 'application/octet-stream', 'Content-Security-Policy': policy,
        'Cache-Control': 'no-cache', ETag: etag, Vary: 'Accept-Encoding', 'X-Content-Type-Options': 'nosniff',
        ...(coding ? {'Content-Encoding': coding} : {})}, name);
      if (req.headers['if-none-match'] === etag) res.writeHead(304, headers).end();
      else res.writeHead(200, headers).end(req.method === 'HEAD' ? undefined : body);
    } catch { res.writeHead(500).end(); }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {origin: `https://127.0.0.1:${server.address().port}`, requests, close: () => { server.closeAllConnections(); server.close(); }};
}

function get(url, ca) {
  return new Promise((resolve, reject) => {
    const sent = request(url, {method: 'GET', ca, agent: false, timeout: 20000,
      headers: {'Accept-Encoding': 'br, gzip', 'User-Agent': 'farseed-preflight'}}, response => {
      const chunks = [];
      let size = 0;
      response.on('data', chunk => {
        size += chunk.length;
        if (size > 64 << 20) sent.destroy(Error(`${url.pathname} is larger than 64 MiB`));
        else chunks.push(chunk);
      });
      response.on('end', () => resolve({status: response.statusCode, headers: response.headers, raw: Buffer.concat(chunks)}));
      response.on('error', reject);
    });
    sent.on('timeout', () => sent.destroy(Error(`${url.host} did not answer in 20 seconds`)));
    sent.on('error', reject);
    sent.end();
  });
}

// Reads the bundle back from `base` as a browser would and reports what a phone or the page's own
// rules would trip over. With `bundle`, every file must also be byte for byte the local build's.
export async function inspectOrigin(base, {ca, bundle, allowWildcardCors = false} = {}) {
  const origin = new URL(base);
  if (origin.protocol !== 'https:' || origin.username || origin.password || origin.search || origin.hash || !origin.pathname.endsWith('/')) {
    throw Error('the address must be https://HOST/ or https://HOST/PATH/, with no sign-in, query or fragment');
  }
  const names = bundle ? await bundleFiles(bundle) : core;
  const [files, problems, notes] = [[], [], []];
  for (const name of names) {
    const fail = problem => problems.push(`${name}: ${problem}`);
    let response;
    try { response = await get(new URL(name === 'index.html' ? '' : name, origin), ca); } catch (error) { fail(`not read (${error.message})`); continue; }
    const {status, headers, raw} = response;
    if (status !== 200) { fail(`answered ${status}${headers.location ? ` towards ${headers.location}` : ''}, not 200`); continue; }
    const coding = headers['content-encoding'];
    const decode = coding ? codings.find(([token]) => token === coding)?.[2] : bytes => bytes;
    let body;
    try { body = decode(raw); } catch { /* Reported below. */ }
    if (!body) { fail(`sent with Content-Encoding ${coding}, which did not decode`); continue; }
    files.push({name, sha256: sha256(body), bytes: body.length, coding: coding ?? 'identity'});
    if (!coding && body.length >= 4096) fail(`sent uncompressed (${body.length} bytes); serve the .br or .gz file built beside it`);
    const type = String(headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (!types[extname(name)]?.includes(type)) fail(`Content-Type is "${type}", not ${types[extname(name)]?.[0]}`);
    const sentPolicy = headers['content-security-policy'];
    if (['index.html', 'worker.js'].includes(name) && !sentPolicy) fail('no Content-Security-Policy header (ARC-32 requires it on the page and its worker)');
    else if (sentPolicy && policyProblem(sentPolicy)) fail('in its Content-Security-Policy header, ' + policyProblem(sentPolicy));
    const cache = String(headers['cache-control'] ?? '').toLowerCase().split(',').map(value => value.trim());
    const fresh = cache.includes('no-cache') || cache.includes('no-store') || (cache.includes('max-age=0') && cache.includes('must-revalidate'));
    if (!fresh || cache.includes('immutable')) fail(`Cache-Control is "${headers['cache-control'] ?? ''}"; send no-cache, or a phone can run an old file beside a new one`);
    if (!cache.includes('no-store') && !headers.etag && !headers['last-modified']) fail('no ETag or Last-Modified to revalidate with');
    if (headers['access-control-allow-origin'] === '*') {
      (allowWildcardCors ? notes : problems).push(`${name}: Access-Control-Allow-Origin is *, so any site can read it`);
    }
    for (const problem of contentProblems(name, body)) fail(problem);
    if (bundle && !body.equals(await readFile(join(bundle, name)))) fail(`differs from ${join(bundle, name)}`);
  }
  // Deployment settings sit beside the page and are public; only their field names are reported.
  try {
    const {status, raw, headers} = await get(new URL(settings, origin), ca);
    const coding = codings.find(([token]) => token === headers['content-encoding']);
    const fields = status === 200 ? Object.keys(JSON.parse((coding ? coding[2](raw) : raw).toString())).sort() : null;
    if (fields) notes.push(`${settings}: present with ${fields.join(', ')}${fields.includes('relay_key') ? '; its relay_key is readable by anyone who opens the page' : ''}`);
    else if (status === 404) notes.push(`${settings}: absent, so the page offers no provider until it is added`);
    else problems.push(`${settings}: answered ${status}, not 200 or 404`);
  } catch (error) { problems.push(`${settings}: not read as JSON (${error.message})`); }
  return {files, problems, notes};
}

function report(title, {files, problems, notes}) {
  console.log(title);
  for (const file of files) console.log(`  ${file.sha256}  ${file.name}${file.coding ? ` (${file.coding})` : ''}`);
  for (const note of notes) console.log(`  note: ${note}`);
  for (const problem of problems) console.log(`  FAIL ${problem}`);
  console.log(problems.length ? `FAIL ${problems.length} problem(s)` : `PASS ${files.length} files`);
  return problems.length ? 1 : 0;
}

async function main([mode, target, ...rest]) {
  const options = {};
  for (let index = 0; index < rest.length; index++) {
    if (rest[index] === '--allow-wildcard-cors') options.allowWildcardCors = true;
    else if (rest[index] === '--bundle' && rest[index + 1]) options.bundle = rest[++index];
    else if (rest[index] === '--ca-file' && rest[index + 1]) options.ca = await readFile(rest[++index]);
    else target = undefined;
  }
  if (mode === 'bundle' && target && !rest.length) return report(`Bundle ${target}`, await checkBundle(target));
  if (mode === 'url' && target) return report(`Origin ${target}, read only`, await inspectOrigin(target, options));
  if (mode === 'fixture' && target && !rest.length) {
    const tls = loopbackCertificate();
    const host = await serveBundle(target, tls);
    try {
      return report(`Loopback host for ${target}, with the headers a real host must send`,
        await inspectOrigin(host.origin + '/', {ca: tls.cert, bundle: target}));
    } finally { host.close(); }
  }
  console.error('usage: release-origin.mjs bundle DIR | fixture DIR | url https://HOST/PATH/ [--bundle DIR] [--ca-file PEM] [--allow-wildcard-cors]');
  return 2;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2)).catch(error => { console.error(`FAIL ${error.message}`); return 1; });
}
