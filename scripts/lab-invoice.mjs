// Re-encodes a regtest BOLT11 invoice (lnbcrt...) with the real-network prefix (lnbc...) for a local
// provider lab. Farseed accepts only lnbc invoices and stays that way; the lab changes the paper, not
// the product. Amount, payment hash, times and description are kept word for word. The signature is
// made with a throwaway key, so the invoice names a node that does not exist and no real wallet can
// pay it. The lab pays the original regtest invoice.
import {createECDH, createHash, createHmac} from 'node:crypto';

const ALPHABET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const sha256 = data => createHash('sha256').update(data).digest();
const number = bytes => BigInt('0x' + Buffer.from(bytes).toString('hex'));
const bytes32 = value => Buffer.from(value.toString(16).padStart(64, '0'), 'hex');
const publicPoint = secret => {
  const pair = createECDH('secp256k1');
  pair.setPrivateKey(secret);
  return pair.getPublicKey(null, 'uncompressed');
};

function checksum(prefix, words) {
  let value = 1;
  for (const word of [...prefix].map(c => c.charCodeAt(0) >> 5).concat(0, [...prefix].map(c => c.charCodeAt(0) & 31), words)) {
    const top = value >>> 25;
    value = ((value & 0x1ffffff) << 5) ^ word;
    [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3].forEach((g, i) => { if ((top >>> i) & 1) value ^= g; });
  }
  return value >>> 0;
}

function bytesOf(words) {
  const out = [];
  let held = 0, bits = 0;
  for (const word of words) {
    held = (held << 5) | word;
    bits += 5;
    if (bits >= 8) { bits -= 8; out.push((held >> bits) & 255); held &= (1 << bits) - 1; }
  }
  if (bits) out.push((held << (8 - bits)) & 255); // BOLT11 pads the signed data with zero bits
  return Buffer.from(out);
}

function wordsOf(data) {
  const out = [];
  let held = 0, bits = 0;
  for (const byte of data) {
    held = (held << 8) | byte;
    bits += 8;
    while (bits >= 5) { bits -= 5; out.push((held >> bits) & 31); held &= (1 << bits) - 1; }
  }
  if (bits) out.push((held << (5 - bits)) & 31);
  return out;
}

export function decode(invoice) {
  const split = invoice.lastIndexOf('1');
  const prefix = invoice.slice(0, split);
  const words = [...invoice.slice(split + 1)].map(c => ALPHABET.indexOf(c));
  if (split < 4 || words.includes(-1) || words.length < 117 || checksum(prefix, words) !== 1) throw Error('not a valid invoice');
  const tags = [];
  for (let i = 7; i < words.length - 110;) {
    const size = words[i + 1] * 32 + words[i + 2];
    tags.push({type: ALPHABET[words[i]], words: words.slice(i, i + 3 + size)});
    i += 3 + size;
  }
  return {prefix, time: words.slice(0, 7), tags, signature: words.slice(-110, -6)};
}

// The same regtest invoice and key always give the same result, as the page compares invoices exactly.
export function reencode(invoice, secret) {
  if (!invoice.startsWith('lnbcrt')) throw Error('only a regtest invoice is re-encoded');
  const {prefix: old, time, tags} = decode(invoice);
  const prefix = 'lnbc' + old.slice('lnbcrt'.length);
  const data = [...time, ...tags.filter(tag => tag.type !== 'n').flatMap(tag => tag.words)];
  const hash = sha256(Buffer.concat([Buffer.from(prefix), bytesOf(data)]));
  const nonce = createHmac('sha256', secret).update(hash).digest();
  const point = publicPoint(nonce);
  const r = number(point.subarray(1, 33)) % ORDER;
  let inverse = 1n;
  for (let base = number(nonce) % ORDER, power = ORDER - 2n; power; power >>= 1n, base = base * base % ORDER) {
    if (power & 1n) inverse = inverse * base % ORDER;
  }
  let s = inverse * (number(hash) + r * number(secret)) % ORDER;
  let recovery = point[64] & 1;
  if (s > ORDER / 2n) { s = ORDER - s; recovery ^= 1; }
  const words = [...data, ...wordsOf(Buffer.concat([bytes32(r), bytes32(s), Buffer.from([recovery])]))];
  const check = checksum(prefix, [...words, 0, 0, 0, 0, 0, 0]) ^ 1;
  for (let i = 0; i < 6; i++) words.push((check >>> (5 * (5 - i))) & 31);
  return prefix + '1' + words.map(word => ALPHABET[word]).join('');
}
