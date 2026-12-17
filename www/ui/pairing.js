const pairingPrefix = 'farseed-pair-v1:';

export function parsePairingCode(code) {
  code = code.trim();
  if (!code.startsWith(pairingPrefix) || code.length > 1024) throw Error('Invalid pairing code');
  const payload = code.slice(pairingPrefix.length);
  if (!/^[A-Za-z0-9_-]+$/.test(payload)) throw Error('Invalid pairing code');
  const encoded = payload.replaceAll('-', '+').replaceAll('_', '/');
  const bytes = atob(encoded);
  if (btoa(bytes).replace(/=+$/, '') !== encoded) throw Error('Invalid pairing code');
  const json = new TextDecoder('utf-8', {fatal: true}).decode(Uint8Array.from(bytes, byte => byte.charCodeAt(0)));
  const data = JSON.parse(json);
  // Count the field separators outside strings so duplicate keys cannot be silently overwritten.
  const separators = json.match(/"(?:[^"\\]|\\.)*"|:/gs)?.filter(token => token === ':').length;
  // Four fields, or five with an optional self-hosted relay (`pair-machine.sh --relay`).
  const keys = data && typeof data === 'object' && !Array.isArray(data) ? Object.keys(data) : [];
  const fields = Object.hasOwn(data ?? {}, 'relay') ? 5 : 4;
  if (keys.length !== fields || separators !== fields) {
    throw Error('Invalid pairing code');
  }
  const {host, port, user, pin, relay} = data;
  const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
  if (typeof host !== 'string' || host.length > 253 || !host.split('.').every(part => label.test(part)) ||
      !Number.isInteger(port) || port < 1 || port > 65535 ||
      typeof user !== 'string' || !/^(?:[A-Za-z0-9][A-Za-z0-9_-]{0,63}|_[a-z0-9_-]{0,31})$/.test(user) ||
      typeof pin !== 'string' || !/^SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]$/.test(pin)) {
    throw Error('Invalid pairing code');
  }
  if (fields === 5 && !validRelayUrl(relay)) throw Error('Invalid pairing code');
  return fields === 5 ? {host, port, user, pin, relay} : {host, port, user, pin};
}

// The harness's relay URL grammar: wss://, a DNS name or IPv4 address, an optional port and a
// path of plain segments ending in /, with no user, query, fragment, escapes or dot segments.
export function validRelayUrl(text) {
  if (typeof text !== 'string' || text.length > 2048 || !text.endsWith('/')) return false;
  const match = /^wss:\/\/([^/:]+)(?::([0-9]{1,5}))?(\/.*)$/.exec(text);
  if (!match) return false;
  const [, name, port, path] = match;
  const label = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
  return name.length <= 253 && name.split('.').every(part => label.test(part)) &&
    (port === undefined || (Number(port) >= 1 && Number(port) <= 65535)) &&
    path.split('/').every(segment => segment !== '.' && segment !== '..' && /^[A-Za-z0-9_.-]*$/.test(segment));
}
