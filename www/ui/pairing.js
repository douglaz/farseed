const hostName = name => name.length <= 253 &&
  name.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(part));

// A pairing code's fields: v1 carries the connection, v2 adds whether the command authorized this
// device's key and whether passwordless sudo works. `facts` is null for a v1 code.
function readPairingCode(code) {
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
export const pairingCodeFacts = code => readPairingCode(code).facts;

const pairScript = 'curl -fsS https://raw.githubusercontent.com/douglaz/farseed/main/scripts/pair-machine.sh -o farseed-pair-machine.sh && sh farseed-pair-machine.sh';

// The command to run on the server. With `nat` it also names the relay and the server's name there;
// `missing` says what to fill in first, so a command with placeholders is never copied.
export function pairCommand(nat) {
  if (!nat) return {text: pairScript};
  const relay = nat.relay.trim(), target = nat.target.trim().toLowerCase();
  const [name, port, ...rest] = target.split(':');
  const missing = !validRelayUrl(relay) ? 'Enter your relay address first. It looks like wss://relay.example.org/ and ends in /.'
    : rest.length || !hostName(name) || !/^[1-9][0-9]{0,4}$/.test(port ?? '22') || Number(port ?? 22) > 65535
      ? 'Enter a server name such as home-lab:22.' : undefined;
  return {text: `${pairScript} --relay ${missing ? 'wss://relay.example.org/' : relay} --target ${missing ? 'home-lab:22' : `${name}:${port ?? 22}`}`, missing};
}

// What stopped a connection on its way to a server, in plain English with the next steps, or nothing
// when the saved `reason` is not about the connection. A browser hides why a relay did not answer,
// so `check` opens the relay's health page, where the operator can see it.
export function connectionProblem(reason, target = {}) {
  if (typeof reason !== 'string') return;
  const server = target.host ? `${target.host}:${target.port}` : 'your server';
  const connector = 'On a home server, check that farseed-relay agent is running.';
  const resume = 'Then press Resume.';
  const relayCheck = (() => {
    if (!validRelayUrl(target.relay)) return;
    try {
      const url = new URL(`https://${target.relay.slice('wss://'.length)}healthz`);
      if (url.protocol === 'https:') return url.href;
    } catch { /* The browser could not parse the relay address. */ }
  })();
  const refusals = {
    destination: {pill: 'Server offline', text: 'The relay answered, but your server is not connected to it.', steps: [
      `On the home server, start farseed-relay agent with --target ${server}. Once running, it reconnects by itself.`,
      `If it is running, check that the relay’s configuration lists ${server} for this browser.`, resume]},
    dial: {pill: 'SSH not answering', text: 'The relay answered, but your server’s SSH service did not.', steps: [
      'Check that the server is on and its SSH service is running.',
      'On a home server, check that the --local address of farseed-relay agent is right, usually 127.0.0.1:22.', resume]},
    pass: {pill: 'Relay access needed', text: 'The relay does not know this browser yet.', steps: [
      'Open Public keys & access below, press Show public keys and copy the Relay AUTH public key.',
      `Add it to the relay’s configuration under [[client]] with ${server} in its destinations, and restart the relay.`, resume]},
    auth: {pill: 'Relay access needed', text: 'The relay could not verify this browser.', steps: [
      'Set this phone’s date and time automatically.',
      'Check that the relay’s url setting is exactly the relay address you paired with.', resume]},
    pace: {pill: 'Relay busy', text: 'The relay is limiting new connections for a moment.', steps: ['Wait ten seconds, then press Resume.']},
  };
  const problem = (() => {
    if (reason.includes('host-key mismatch; verify')) return {pill: 'Check fingerprint', tone: 'err',
      text: 'The server’s identity does not match the fingerprint you trusted, so Farseed stopped before signing in.', steps: [
        'If you did not change the server, its address may lead to another machine. Find out why before you continue.',
        'If you reinstalled it or changed its SSH keys, run the pairing command on it again and add it as a new server with the new code.']};
    const refused = /relay refused the connection: ([a-z]+)/.exec(reason);
    if (refused) return Object.hasOwn(refusals, refused[1]) ? refusals[refused[1]] : undefined;
    const failed = /transport or authentication failed; check connection configuration: (.*)/s.exec(reason)?.[1];
    if (/^(?:relay (?:websocket|events|verdict)|challenge|AUTH): /.test(failed)) return {pill: 'Relay unreachable', check: relayCheck,
      text: 'Farseed could not connect to your relay.', steps: relayCheck ? [
        'Check this phone’s internet connection, then open the relay check below.',
        'If it says ok, the relay works. Press Resume.',
        'If it shows a certificate warning, renew the relay’s TLS certificate.',
        'If it shows anything else or does not load, start farseed-relay serve, and check the relay address.',
      ] : ['Check this phone’s internet connection and the relay address.', resume]};
    if (failed?.startsWith('authentication refused')) return {pill: 'Sign-in refused',
      text: 'The server answered, but did not accept this vault’s SSH key.', steps: [
        'Open Public keys & access below, press Show public keys and copy the SSH authorized_keys line.',
        `Add it to ~/.ssh/authorized_keys for ${target.user ? `the login ${target.user}` : 'your login'} on the server.`, resume]};
    if (/^(?:ssh|authentication): /.test(failed)) return {pill: 'Connection lost',
      text: 'The connection to your server dropped before sign-in finished.', steps: [connector, resume]};
    if (reason.startsWith('Can\'t reach the machine. ')) return {pill: 'Reconnecting', check: relayCheck, text: reason,
      steps: [`If this lasts, check that the relay is running. ${connector}`]};
  })();
  if (!problem) return;
  const pending = /for pending call \d+/.test(reason) ? ' The earlier command will not be run twice.'
    : reason.includes('The command has not been sent') ? ' The next command was not sent.' : '';
  return {tone: 'warn', ...problem, text: problem.text + pending};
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
