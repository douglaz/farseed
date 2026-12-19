import {diagnose} from './diagnostics.js';

const hostName = name => name.length <= 253 &&
  name.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(part));

// A pairing code's fields: v1 carries the connection, v2 adds whether the command authorized this
// device's key and whether passwordless sudo works. `facts` is null for a v1 code.
export function readPairingCode(code) {
  code = code.trim();
  const version = code.startsWith('farseed-pair-v2:') ? 2 : code.startsWith('farseed-pair-v1:') ? 1 : 0;
  if (!version || code.length > 1024) throw Error('Invalid pairing code');
  const payload = code.slice('farseed-pair-v1:'.length);
  if (!/^[A-Za-z0-9_-]+$/.test(payload)) throw Error('Invalid pairing code');
  const encoded = payload.replaceAll('-', '+').replaceAll('_', '/');
  const bytes = atob(encoded);
  if (btoa(bytes).replace(/=+$/, '') !== encoded) throw Error('Invalid pairing code');
  const json = new TextDecoder('utf-8', {fatal: true}).decode(Uint8Array.from(bytes, byte => byte.charCodeAt(0)));
  const data = JSON.parse(json);
  // Count the field separators outside strings so duplicate keys cannot be silently overwritten.
  const separators = json.match(/"(?:[^"\\]|\\.)*"|:/gs)?.filter(token => token === ':').length;
  // Four fields, or five with an optional self-hosted relay (`pair-machine.sh --relay`); v2 adds two facts.
  const keys = data && typeof data === 'object' && !Array.isArray(data) ? Object.keys(data) : [];
  const fields = (Object.hasOwn(data ?? {}, 'relay') ? 5 : 4) + (version === 2 ? 2 : 0);
  if (keys.length !== fields || separators !== fields) {
    throw Error('Invalid pairing code');
  }
  const {host, port, user, pin, relay, authorized, sudo} = data;
  if (typeof host !== 'string' || !hostName(host) ||
      !Number.isInteger(port) || port < 1 || port > 65535 ||
      typeof user !== 'string' || !/^(?:[A-Za-z0-9][A-Za-z0-9_-]{0,63}|_[a-z0-9_-]{0,31})$/.test(user) ||
      typeof pin !== 'string' || !/^SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]$/.test(pin) ||
      (version === 2 && (typeof authorized !== 'boolean' || typeof sudo !== 'boolean'))) {
    throw Error('Invalid pairing code');
  }
  if (Object.hasOwn(data, 'relay') && !validRelayUrl(relay)) throw Error('Invalid pairing code');
  return {fields: Object.hasOwn(data, 'relay') ? {host, port, user, pin, relay} : {host, port, user, pin},
    facts: version === 2 ? {authorized, sudo} : null};
}

export const parsePairingCode = code => readPairingCode(code).fields;

// The pairing script, pinned to a commit of the main branch (no release tag exists yet) and to
// its SHA-256, which the page shows. The command checks the download before running it.
// A change to scripts/pair-machine.sh needs a new pin: commit the script, then point both here.
export const pairScriptPin = {
  commit: '8c9d3a5008613cb4791a4a0ed15360e9b5b07664',
  sha256: '456d33245ccfcb5591b3b808fa6fd5e195a3e6b69bfdafb1c7ec2f19949cf0db',
};
const pairScriptUrl = `https://raw.githubusercontent.com/douglaz/farseed/${pairScriptPin.commit}/scripts/pair-machine.sh`;
const pairScript = `(dir=$(mktemp -d) && trap 'rm -f -- "$dir/farseed-pair.sh"; rmdir -- "$dir"' 0 && cd "$dir" && curl -q -fsSL ${pairScriptUrl} -o farseed-pair.sh && echo '${pairScriptPin.sha256}  farseed-pair.sh' | sha256sum -c - && sh farseed-pair.sh`;
const scriptRelay = text => validRelayUrl(text) &&
  /^wss:\/\/[^/:]+(?::[1-9][0-9]{0,4})?\/(?:[A-Za-z0-9_.-]+\/)*$/.test(text);

// The command to run on the server. `key` is this device's tagged authorized_keys line, which the
// command adds; with `nat` it also names the relay and the server's name there. `missing` says what
// to fill in first, so a command with placeholders is never copied.
export function pairCommand(nat, key) {
  const authorize = /^ssh-ed25519 [A-Za-z0-9+/]{68} # farseed:[a-z0-9][a-z0-9-]{0,31}:SHA256:[A-Za-z0-9+/]{43}$/.test(key ?? '')
    ? ` --authorize '${key}'` : '';
  const waiting = authorize ? undefined : 'Preparing this phone’s key…';
  if (!nat) return {text: `${pairScript}${authorize})`, missing: waiting};
  const relay = nat.relay.trim(), target = nat.target.trim().toLowerCase();
  const [name, port, ...rest] = target.split(':');
  const relayOk = scriptRelay(relay);
  const missing = !relayOk ? 'Enter your relay address first. It looks like wss://relay.example.org/ and ends in /.'
    : rest.length || !hostName(name) || !/^[1-9][0-9]{0,4}$/.test(port ?? '22') || Number(port ?? 22) > 65535
      ? 'Enter a server name such as home-lab:22.' : waiting;
  return {text: `${pairScript}${authorize} --relay ${relayOk ? relay : 'wss://relay.example.org/'} --target ${missing && missing !== waiting ? 'home-lab:22' : `${name}:${port ?? 22}`})`, missing};
}

// The read-only server check, with this server's relay when it has one.
export function checkCommand(relay) {
  // The server check probes the relay's root health endpoint. Keep older pairing URLs usable.
  const authority = validRelayUrl(relay) ? /^wss:\/\/([^/:]+)(?::([0-9]+))?/.exec(relay) : null;
  const argument = authority ? ` --relay wss://${authority[1]}${authority[2] ? `:${Number(authority[2])}` : ''}/` : '';
  return `${pairScript} --check${argument})`;
}

// What stopped a connection on its way to a server, from the failure table, or nothing when the
// saved `reason` is not about the connection. A browser hides why a relay did not answer, so
// `check` opens the relay's health page, where the operator can see it.
const pills = {
  'relay-unreachable': 'Relay unreachable', clock: 'Relay access needed', 'relay-key': 'Relay access needed',
  'relay-destination': 'Server offline', 'server-offline': 'SSH not answering', paced: 'Relay busy',
  'relay-protocol': 'Relay refused', 'host-key': 'Check fingerprint', 'key-refused': 'Sign-in refused',
  stalled: 'Connection lost', connection: 'Connection lost',
};
export function connectionProblem(reason, target = {}, relayKey) {
  if (typeof reason !== 'string') return;
  const server = target.host ? `${target.host}:${target.port}` : undefined;
  const relayCheck = (() => {
    if (!validRelayUrl(target.relay)) return;
    try {
      const url = new URL(`https://${target.relay.slice('wss://'.length)}healthz`);
      if (url.protocol === 'https:') return url.href;
    } catch { /* The browser could not parse the relay address. */ }
  })();
  // The page's own plain line while it keeps trying: a status, not a failure.
  if (reason.startsWith('Can\'t reach the machine. ')) return {tone: 'warn', pill: 'Reconnecting', check: relayCheck, text: reason,
    steps: [`If this lasts, check that the relay is running. ${diagnose({trial: {cause: 'relay', reason: 'dial'}}).cause}`]};
  const found = diagnose({reason}, {user: target.user, server, relayKey});
  if (!found || !Object.hasOwn(pills, found.id)) return;
  const pending = /for pending call \d+/.test(reason) ? ' The earlier command will not be run twice.'
    : reason.includes('The command has not been sent') ? ' The next command was not sent.' : '';
  const step = found.next.command ? `${found.next.doc ?? found.next.label}\n${found.next.command}` : found.next.doc ?? `${found.next.label}.`;
  return {tone: found.id === 'host-key' ? 'err' : 'warn', pill: pills[found.id], id: found.id,
    text: found.title + pending, steps: [found.cause, step, ...(found.id === 'host-key' ? [] : ['Then press Resume.'])],
    ...(found.id === 'relay-unreachable' && relayCheck && {check: relayCheck})};
}

// The harness's relay URL grammar: wss://, a DNS name or IPv4 address, an optional port and a
// path of plain segments ending in /, with no user, query, fragment, escapes or dot segments.
export function validRelayUrl(text) {
  if (typeof text !== 'string' || text.length > 2048 || !text.endsWith('/') || /[^A-Za-z0-9_.:/-]/.test(text)) return false;
  const match = /^wss:\/\/([^/:]+)(?::([0-9]{1,5}))?(\/.*)$/.exec(text);
  if (!match) return false;
  const [, name, port, path] = match;
  return hostName(name) &&
    (port === undefined || (Number(port) >= 1 && Number(port) <= 65535)) &&
    path.split('/').every(segment => segment !== '.' && segment !== '..' && /^[A-Za-z0-9_.-]*$/.test(segment));
}
