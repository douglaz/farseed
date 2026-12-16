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
  if (!data || typeof data !== 'object' || Array.isArray(data) || Object.keys(data).length !== 4 || separators !== 4) {
    throw Error('Invalid pairing code');
  }
  const {host, port, user, pin} = data;
  const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
  if (typeof host !== 'string' || host.length > 253 || !host.split('.').every(part => label.test(part)) ||
      !Number.isInteger(port) || port < 1 || port > 65535 ||
      typeof user !== 'string' || !/^(?:[A-Za-z0-9][A-Za-z0-9_-]{0,63}|_[a-z0-9_-]{0,31})$/.test(user) ||
      typeof pin !== 'string' || !/^SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]$/.test(pin)) {
    throw Error('Invalid pairing code');
  }
  return {host, port, user, pin};
}
