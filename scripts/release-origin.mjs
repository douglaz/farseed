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
  '.wasm': ['application/wasm'], '.png': ['image/png'], '.svg': ['image/svg+xml'], '.webmanifest': ['application/manifest+json', 'application/json'],
  '.txt': ['text/plain']};
const codings = [['br', '.br', brotliDecompressSync], ['gzip', '.gz', gunzipSync]];
const core = ['index.html', 'boot.js', 'worker.js', 'app.webmanifest', 'icon.svg', 'apple-touch-icon.png', 'pkg/tau_web.js', 'pkg/tau_web_bg.wasm',
  'THIRD-PARTY-NOTICES.txt'];
const settings = 'poc-defaults.json';
// The build's own list of file hashes (scripts/web_preparation.py): published, never fetched by the page.
const checksums = 'SHA256SUMS';
const dark = '#0b1310';
const maxBody = 64 * 1024 * 1024;
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

// A policy as {directive: sorted sources}, and how it differs from ARC-33.
function directives(text) {
  const result = new Map();
  for (const part of text.split(';')) {
    const [directive, ...sources] = part.trim().split(/\s+/);
    const name = directive.toLowerCase();
    if (!name) continue;
    if (result.has(name)) return null;
    result.set(name, sources.sort().join(' '));
  }
  return result;
}
export function policyProblem(text = '') {
  if (text.includes(',')) return 'more than one policy is sent';
  if (/[^\t\r\n\f -~]/.test(text)) return 'the policy contains invalid whitespace or characters';
  const found = directives(text), wanted = directives(policy);
  if (!found) return 'a policy directive is repeated';
  const different = [...wanted.keys()].filter(name => found.get(name) !== wanted.get(name));
  if (different.length) return 'the policy differs from ARC-33 in ' + different.join(', ');
  return found.size === wanted.size ? null : 'the policy contains directives outside ARC-33';
}

// What is wrong inside one file of the bundle, wherever its bytes came from.
function contentProblems(name, bytes) {
  if (name === 'apple-touch-icon.png') {
    const prefix = Buffer.from('89504e470d0a1a0a0000000d49484452000000b4000000b4', 'hex');
    return bytes.subarray(0, prefix.length).equals(prefix) ? [] : ['must be a 180x180 PNG'];
  }
  const text = extname(name) === '.wasm' ? '' : bytes.toString();
  const problems = [];
  if (/serviceWorker/.test(text)) problems.push('registers or mentions a Service Worker, which can keep an old app alive after an update');
  if (name === 'index.html') {
    const meta = /<meta http-equiv="Content-Security-Policy" content="([^"]*)">/.exec(text);
    if (policyProblem(meta?.[1])) problems.push('in its <meta>, ' + policyProblem(meta?.[1]));
    if (meta && /<script/.test(text.slice(0, meta.index))) problems.push('a script comes before the policy');
    for (const tag of ['<link rel="manifest" href="app.webmanifest">', '<link rel="icon" href="icon.svg" type="image/svg+xml">',
      '<link rel="apple-touch-icon" sizes="180x180" href="apple-touch-icon.png">',
      `<meta name="theme-color" content="${dark}">`]) {
      if (!text.includes(tag)) problems.push(`lacks ${tag}`);
    }
  } else if (name === 'app.webmanifest') {
    let manifest = {};
    try { manifest = JSON.parse(text); } catch { problems.push('is not JSON'); }
    const wanted = {name: 'Farseed', short_name: 'Farseed', start_url: './', scope: './', display: 'standalone'};
    for (const [field, value] of Object.entries(wanted)) {
      if (manifest?.[field] !== value) problems.push(`${field} must be ${JSON.stringify(value)}`);
    }
    for (const field of ['theme_color', 'background_color']) {
      if (manifest?.[field] !== dark) problems.push(`${field} must match the dark page background (${dark})`);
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
  return (await allFiles(directory)).filter(name => !codings.some(([, suffix]) => name.endsWith(suffix)) &&
    name !== settings && name !== checksums);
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
    if (extname(name) === '.png') continue; // PNG is already compressed.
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
// `alter(headers, name, path)` lets a check take one of them away.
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
        'Cache-Control': 'no-cache', ETag: etag, Vary: 'Accept-Encoding', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY',
        ...(coding ? {'Content-Encoding': coding} : {})}, name, path);
      if (req.headers['if-none-match'] === etag) res.writeHead(304, headers).end();
      else res.writeHead(200, headers).end(req.method === 'HEAD' ? undefined : body);
    } catch { res.writeHead(500).end(); }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {origin: `https://127.0.0.1:${server.address().port}`, requests, close: () => new Promise(resolve => {
    server.closeAllConnections();
    server.close(resolve);
  })};
}

function get(url, ca, limit = maxBody) {
  return new Promise((resolve, reject) => {
    const sent = request(url, {method: 'GET', ca, agent: false, rejectUnauthorized: true, minVersion: 'TLSv1.2', maxHeaderSize: 16384,
      headers: {'Accept-Encoding': 'br, gzip', 'User-Agent': 'farseed-preflight'}}, response => {
      const status = response.statusCode;
      const headers = response.headers;
      response.on('error', () => reject(Error('response interrupted')));
      if (status !== 200) {
        resolve({status, headers});
        response.destroy();
        return;
      }
      const chunks = [];
      let size = 0;
      const oversized = () => {
        reject(Error('response exceeds the byte limit'));
        response.destroy();
      };
      if (Number(headers['content-length']) > limit) { oversized(); return; }
      response.on('data', chunk => {
        size += chunk.length;
        if (size > limit) oversized();
        else chunks.push(chunk);
      });
      response.on('end', () => resolve({status, headers, policies: response.headersDistinct['content-security-policy'] ?? [], raw: Buffer.concat(chunks, size)}));
    });
    const deadline = setTimeout(() => {
      reject(Error('request exceeded 20 seconds'));
      sent.destroy();
    }, 20000);
    sent.on('error', () => reject(Error('HTTPS request failed (connection, TLS or HTTP framing)')));
    sent.on('close', () => clearTimeout(deadline));
    sent.end();
  });
}

function originURL(base) {
  const invalid = 'the address must be https://HOST/ or https://HOST/PATH/, with no sign-in, query or fragment';
  if (!/^https:\/\/[^/]+\//i.test(base) || /[\s\x00-\x1f\x7f\\?#@]|%(?:0[0-9a-f]|1[0-9a-f]|7f|2f|5c)/i.test(base)) throw Error(invalid);
  const origin = URL.canParse(base) ? new URL(base) : null;
  if (origin?.protocol !== 'https:' || !origin.pathname.endsWith('/')) throw Error(invalid);
  return origin;
}

function decodedBody(raw, coding, limit = maxBody) {
  if (!coding) return raw;
  const decode = codings.find(([token]) => token === coding)?.[2];
  try { return decode?.(raw, {maxOutputLength: limit}); } catch { return undefined; }
}

// Read only the operator's HTTPS origin, including when checking a bundle under a path prefix.
export async function inspectOrigin(base, {ca, bundle, allowWildcardCors = false} = {}) {
  const origin = originURL(base);
  let names = core;
  if (bundle) {
    try { names = await bundleFiles(bundle); } catch { throw Error('the local bundle could not be listed'); }
    if (core.some(name => !names.includes(name))) throw Error('the local bundle is missing a required file');
    if (names.some(name => !/^(?:[a-z0-9_-][a-z0-9_.-]*\/)*[a-z0-9_-][a-z0-9_.-]*$/i.test(name))) {
      throw Error('the local bundle contains an invalid asset path');
    }
  }
  const [files, problems, notes] = [[], [], []];
  for (const name of names) {
    const fail = problem => problems.push(`${name}: ${problem}`);
    let response;
    try { response = await get(new URL(name === 'index.html' ? '' : name, origin), ca); } catch (error) { fail(`not read (${error.message})`); continue; }
    const {status, headers, policies, raw} = response;
    if (status !== 200) {
      fail(status >= 300 && status < 400 ? `answered ${status}; redirects are refused` : `answered ${status}, expected 200`);
      continue;
    }
    const coding = headers['content-encoding'];
    const body = decodedBody(raw, coding);
    if (!body) { fail('Content-Encoding is unsupported or the body failed bounded decompression'); continue; }
    files.push({name, sha256: sha256(body), bytes: body.length, coding: coding ?? 'identity'});
    if (!coding && extname(name) !== '.png' && body.length >= 4096) fail(`sent uncompressed (${body.length} bytes); serve the .br or .gz file built beside it`);
    if (coding && !String(headers.vary ?? '').toLowerCase().split(',').some(value => value.trim() === 'accept-encoding')) {
      fail('compressed response lacks Vary: Accept-Encoding');
    }
    const type = String(headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (!types[extname(name)]?.includes(type)) fail(`wrong Content-Type; expected ${types[extname(name)]?.[0] ?? 'a supported asset type'}`);
    const sentPolicy = policies[0];
    if (policies.length > 1) fail('in its Content-Security-Policy header, more than one policy is sent');
    else if (['index.html', 'worker.js'].includes(name) && !sentPolicy) fail('no Content-Security-Policy header (ARC-32 requires it on the page and its worker)');
    else if (sentPolicy && policyProblem(sentPolicy)) fail('in its Content-Security-Policy header, ' + policyProblem(sentPolicy));
    if (name === 'index.html') {
      const framed = sent => String(sent['x-frame-options'] ?? '').trim().toUpperCase() !== 'DENY';
      if (framed(headers)) fail('no X-Frame-Options: DENY; another page could show the app inside its own');
      // The page also answers at its file name, unless the host refuses or redirects that address.
      const direct = await get(new URL(name, origin), ca).catch(() => null);
      if (direct?.status === 200 && framed(direct.headers)) fail('no X-Frame-Options: DENY at its own file name; another page could show the app inside its own');
    }
    const cache = String(headers['cache-control'] ?? '').toLowerCase().split(',').map(value => value.trim());
    const fresh = cache.includes('no-cache') || cache.includes('no-store') || (cache.includes('max-age=0') && cache.includes('must-revalidate'));
    if (!fresh || cache.includes('immutable')) fail('unsafe Cache-Control; send no-cache so a phone revalidates every load');
    if (!cache.includes('no-store') && !headers.etag && !headers['last-modified']) fail('no ETag or Last-Modified to revalidate with');
    if (String(headers['access-control-allow-origin'] ?? '').split(',').some(value => value.trim() === '*')) {
      (allowWildcardCors ? notes : problems).push(`${name}: Access-Control-Allow-Origin is *, so any site can read it`);
    }
    for (const problem of contentProblems(name, body)) fail(problem);
    if (bundle) {
      const local = await readFile(join(bundle, name)).catch(() => null);
      if (!local) fail('could not read the local bundle file');
      else if (!body.equals(local)) fail('differs from the local bundle');
    }
  }
  // Settings are public. Report presence and the known credential field without echoing inputs.
  try {
    const {status, raw, headers} = await get(new URL(settings, origin), ca, 65536);
    if (status === 200) {
      const found = JSON.parse(decodedBody(raw, headers['content-encoding'], 65536).toString());
      if (!found || typeof found !== 'object' || Array.isArray(found)) throw Error();
      notes.push(`${settings}: present${Object.hasOwn(found, 'relay_key') ? '; its relay_key is readable by anyone who opens the page' : ''}`);
    } else if (status === 404) notes.push(`${settings}: absent, so the page offers no provider until it is added`);
    else problems.push(`${settings}: answered ${status}, expected 200 or 404 (redirects are refused)`);
  } catch { problems.push(`${settings}: could not read a bounded JSON object over HTTPS`); }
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
    else if (rest[index] === '--ca-file' && rest[index + 1]) {
      options.ca = await readFile(rest[++index]).catch(() => { throw Error('the CA file could not be read'); });
    }
    else target = undefined;
  }
  if (mode === 'bundle' && target && !rest.length) return report(`Bundle ${target}`, await checkBundle(target));
  if (mode === 'url' && target) return report('HTTPS origin, read only', await inspectOrigin(target, options));
  if (mode === 'fixture' && target && !rest.length) {
    const tls = loopbackCertificate();
    const host = await serveBundle(target, tls);
    try {
      return report(`Loopback host for ${target}, with the headers a real host must send`,
        await inspectOrigin(host.origin + '/', {ca: tls.cert, bundle: target}));
    } finally { await host.close(); }
  }
  console.error('usage: release-origin.mjs bundle DIR | fixture DIR | url https://HOST/PATH/ [--bundle DIR] [--ca-file PEM] [--allow-wildcard-cors]');
  return 2;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2)).catch(error => { console.error(`FAIL ${error.message}`); return 1; });
}
