// node --test scripts/lab-invoice.test.mjs
import assert from 'node:assert/strict';
import {createECDH, createHash, createPublicKey, verify} from 'node:crypto';
import test from 'node:test';
import {decode, reencode} from './lab-invoice.mjs';

// A regtest invoice for 10,000 sat from a local LND node.
const regtest = 'lnbcrt100u1p43a5qupp5kmyryry7auq72sns77gmpmnx34yv5tyzajqcndrelwk69493ckqqdpl2d6kyumrwf5hqarfdahzqur4wf3ksctnv5azq4jdxys8xatzwd3hy6tsw35k7mscqzzsxqzjcsp5e5qm6zkyekw05qn8a42dswzd4nta6c497m0jhmn5f5zh996qlyfs9qxpqysgqcdvykfhn42h0d7f7a5kp3xxqrm0pkz9stm9ucas7ehqxyvzxx388xw8s3a6wg9w0r0ehevv225sj43g3jw9eep3f47x07mqec5k9wyspjnufyp';
const secret = createHash('sha256').update('a throwaway lab key').digest();

test('only the network prefix and the signature change', () => {
  const before = decode(regtest), made = reencode(regtest, secret), after = decode(made);
  assert.equal(after.prefix, before.prefix.replace('lnbcrt', 'lnbc'));
  assert.deepEqual(after.time, before.time);
  assert.deepEqual(after.tags, before.tags.filter(tag => tag.type !== 'n'));
  assert.notDeepEqual(after.signature, before.signature);
  assert.equal(reencode(regtest, secret), made, 'the same invoice gives the same result');
});

test('the signature is the throwaway key’s over the new invoice', () => {
  const made = reencode(regtest, secret), {prefix, time, tags, signature} = decode(made);
  const bits = words => words.map(word => word.toString(2).padStart(5, '0')).join('');
  const bytes = text => Buffer.from((text + '0'.repeat((8 - text.length % 8) % 8)).match(/.{8}/g).map(b => parseInt(b, 2)));
  const signed = Buffer.concat([Buffer.from(prefix), bytes(bits([...time, ...tags.flatMap(tag => tag.words)]))]);
  const pair = createECDH('secp256k1');
  pair.setPrivateKey(secret);
  const point = pair.getPublicKey(), b64 = part => part.toString('base64url');
  const key = createPublicKey({format: 'jwk', key: {kty: 'EC', crv: 'secp256k1', x: b64(point.subarray(1, 33)), y: b64(point.subarray(33))}});
  assert.ok(verify('sha256', signed, {key, dsaEncoding: 'ieee-p1363'}, bytes(bits(signature)).subarray(0, 64)));
});

test('a real-network or damaged invoice is refused', () => {
  assert.throws(() => reencode(reencode(regtest, secret), secret), /only a regtest invoice/);
  assert.throws(() => reencode(regtest.slice(0, -1) + (regtest.endsWith('q') ? 'p' : 'q'), secret), /not a valid invoice/);
});
