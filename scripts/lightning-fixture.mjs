const alphabet = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function words(number, length) {
  return Array.from({length}, (_, i) => Number((number >> BigInt(5 * (length - i - 1))) & 31n));
}

// A checksummed invoice for fixture payments. Its placeholder signature cannot authorize payment.
export function fixtureInvoice(hash, amountMillisats, created, lifetime) {
  const prefix = `lnbc${BigInt(amountMillisats) * 10n}p`;
  const tag = (kind, field) => [alphabet.indexOf(kind), field.length >> 5, field.length & 31, ...field];
  const paymentHash = words(BigInt(`0x${hash}`) << 4n, 52);
  const expiry = words(BigInt(lifetime), 7);
  const data = [...words(BigInt(created), 7), ...tag('p', paymentHash), ...tag('x', expiry),
    ...Array(104).fill(0)];
  const bytes = [...prefix].map(character => character.charCodeAt(0));
  const expanded = [...bytes.map(byte => byte >> 5), 0, ...bytes.map(byte => byte & 31),
    ...data, ...Array(6).fill(0)];
  const checksum = expanded.reduce((sum, word) => {
    let next = ((sum & 0x1ffffff) << 5) ^ word;
    generators.forEach((generator, bit) => {
      if ((sum >> (25 + bit)) & 1) next ^= generator;
    });
    return next;
  }, 1) ^ 1;
  return prefix + '1' + [...data, ...words(BigInt(checksum), 6)].map(word => alphabet[word]).join('');
}

export const fixturePaymentId = '4a'.repeat(32);
