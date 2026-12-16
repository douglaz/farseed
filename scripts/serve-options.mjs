// Options for `scripts/reproduce-local.sh serve`, checked before any build or listener.
// Run directly, it prints the checked options as JSON, or the refusal and exit status 2.
import {createHash} from 'node:crypto';
import {statSync} from 'node:fs';
import {dirname, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const PUBLIC_OPTIONS = ['--public-page-origin', '--public-provider-origin', '--public-relay-url'];
export const SERVE_OPTIONS = ['--machine-ssh', '--machine-host-key', '--machine-user', '--authorized-key-out', '--no-build',
  '--credit', '--custom-offer', '--extra-page-origin', '--live-www', ...PUBLIC_OPTIONS];
// Options that take no value.
const FLAGS = ['--no-build', '--credit', '--custom-offer', '--live-www'];
const ED25519_PREFIX = Buffer.from('0000000b7373682d6564323535313900000020', 'hex');

export class OptionError extends Error {}

function refuse(message) {
  throw new OptionError(message);
}

// Only the exact loopback addresses, so a mistyped endpoint can never leave this computer.
export function machineEndpoint(text) {
  const match = /^(127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})$/.exec(text);
  if (!match || Number(match[2]) > 65535) {
    refuse(`--machine-ssh must be 127.0.0.1:PORT or [::1]:PORT, not ${JSON.stringify(text)}`);
  }
  return {host: match[1], port: Number(match[2]), address: text};
}

// One `ssh-ed25519 <base64>` public key: exactly two fields, canonical base64 of a framed
// 32-byte key. Null for anything else.
export function ed25519Line(text) {
  const fields = typeof text === 'string' ? text.split(' ') : [];
  if (fields.length !== 2 || fields[0] !== 'ssh-ed25519') return null;
  const blob = Buffer.from(fields[1], 'base64');
  if (blob.toString('base64') !== fields[1] || blob.length !== 51 || !blob.subarray(0, 19).equals(ED25519_PREFIX)) return null;
  return {key_type: fields[0], public_key: fields[1], blob};
}

// The page pins only an Ed25519 host key (src/poc/provisioning/lnvps.rs, `published_pin`). This
// checks the form; the fixture server also applies the page's own rule before it starts.
export function machineHostKey(text) {
  const key = ed25519Line(text);
  if (!key) refuse('--machine-host-key must be "ssh-ed25519 <base64>", the type and an encoded Ed25519 key only');
  const fingerprint = 'SHA256:' + createHash('sha256').update(key.blob).digest('base64').replace(/=+$/, '');
  return {key_type: key.key_type, public_key: key.public_key, fingerprint_sha256: fingerprint};
}

// The page's own rule for a login user (src/poc/targets.rs, `valid_login_user`).
export function machineUser(text) {
  if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(text)) {
    refuse(`--machine-user must be 1 to 32 of a-z, 0-9, _ and -, starting with a-z or _, not ${JSON.stringify(text)}`);
  }
  return text;
}

// One more page origin the fake provider answers: a loopback origin exactly as a browser sends it
// in the Origin header, so with an explicit port that is not the scheme's default.
export function extraPageOrigin(text) {
  const match = /^(https?):\/\/(127\.0\.0\.1|\[::1\]|localhost):([1-9][0-9]{0,4})$/.exec(text);
  const port = Number(match?.[3]);
  if (!match || port > 65535 || port === (match[1] === 'https' ? 443 : 80)) {
    refuse('--extra-page-origin must be http:// or https:// with 127.0.0.1, [::1] or localhost and a port other than '
      + `the scheme's default, as the browser sends it, for example https://127.0.0.1:8443, not ${JSON.stringify(text)}`);
  }
  return text;
}

function publicEndpoint(name, text) {
  const relay = name === '--public-relay-url';
  const scheme = relay ? 'wss:' : 'https:';
  const url = URL.parse(text);
  const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  if (!url || url.protocol !== scheme || url.username || url.password || /[?#]/.test(text) || url.hostname.length > 253 ||
      !url.hostname.split('.').every(part => label.test(part)) || url.port === '0' ||
      (relay ? url.href !== text || text.length > 2048 || !/^\/(?:[A-Za-z0-9_.-]+\/)*$/.test(url.pathname) :
        url.origin !== text)) {
    refuse(`${name} needs a canonical ${relay ? 'WSS URL ending in /' : 'HTTPS origin'} without credentials, query or fragment`);
  }
  return text;
}

export function authorizedKeyOut(text, cwd) {
  if (!text) refuse('--authorized-key-out needs a file name');
  const path = resolve(cwd, text);
  let parent;
  try {
    parent = statSync(dirname(path));
  } catch {
    refuse(`--authorized-key-out: the folder of ${path} does not exist`);
  }
  if (!parent.isDirectory()) refuse(`--authorized-key-out: the folder of ${path} is not a folder`);
  let existing = null;
  try {
    existing = statSync(path);
  } catch {}
  if (existing?.isDirectory()) refuse(`--authorized-key-out: ${path} is a folder`);
  return path;
}

export function parseServeOptions(args, cwd = process.cwd()) {
  const given = new Map();
  for (let index = 0; index < args.length; index++) {
    const [name, inline] = args[index].startsWith('--') && args[index].includes('=')
      ? [args[index].slice(0, args[index].indexOf('=')), args[index].slice(args[index].indexOf('=') + 1)]
      : [args[index], undefined];
    if (!SERVE_OPTIONS.includes(name)) refuse(`unknown serve option ${JSON.stringify(args[index])}`);
    if (given.has(name)) refuse(`${name} given twice`);
    if (FLAGS.includes(name)) {
      if (inline !== undefined) refuse(`${name} takes no value`);
      given.set(name, true);
      continue;
    }
    const value = inline ?? args[++index];
    // A forgotten value must not swallow the next option; `--name=--x` still names a value.
    if (value === undefined || (inline === undefined && value.startsWith('--'))) refuse(`${name} needs a value`);
    given.set(name, value);
  }
  const options = {
    machine_ssh: null, machine_host_key: null, machine_user: 'arch', authorized_key_out: null,
    no_build: given.has('--no-build'), credit: given.has('--credit'), custom_offer: given.has('--custom-offer'),
    extra_page_origin: given.has('--extra-page-origin') ? extraPageOrigin(given.get('--extra-page-origin')) : null,
    live_www: given.has('--live-www'),
  };
  for (const name of PUBLIC_OPTIONS) {
    if (given.has(name)) options[name.slice(2).replaceAll('-', '_')] = publicEndpoint(name, given.get(name));
  }
  if (options.public_page_origin && options.public_page_origin === options.public_provider_origin) {
    refuse('public page and provider origins must differ');
  }
  if (given.has('--machine-ssh')) {
    options.machine_ssh = machineEndpoint(given.get('--machine-ssh')).address;
    if (!given.has('--machine-host-key')) refuse('--machine-ssh needs --machine-host-key "ssh-ed25519 <base64>"');
  }
  for (const name of ['--machine-host-key', '--machine-user']) {
    if (given.has(name) && !given.has('--machine-ssh')) refuse(`${name} applies only with --machine-ssh`);
  }
  if (given.has('--machine-host-key')) {
    const key = machineHostKey(given.get('--machine-host-key'));
    options.machine_host_key = `${key.key_type} ${key.public_key}`;
  }
  if (given.has('--machine-user')) options.machine_user = machineUser(given.get('--machine-user'));
  if (given.has('--authorized-key-out')) options.authorized_key_out = authorizedKeyOut(given.get('--authorized-key-out'), cwd);
  return options;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    console.log(JSON.stringify(parseServeOptions(process.argv.slice(2))));
  } catch (error) {
    if (!(error instanceof OptionError)) throw error;
    console.error(`serve: ${error.message}`);
    process.exit(2);
  }
}
