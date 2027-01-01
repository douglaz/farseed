// The journey of rental-journey.mjs at a real provider, with a real server and real money. By hand, and only
// when its owner has agreed: RUNDIR=/absolute/run node scripts/check-provisiond-real.mjs <settings.json>
// The settings, in a private file: {"api": the provider's API, "account": its provider account,
// "offer": the size and place to order, by the offer's id, or a list of them, of which the first that the page
// shows is taken, "invitation_file", "invoice_file",
// "recovery_file": a new file for the recovery code of the balance, which stays,
// "max_first_sats": the most for the first payment, "max_step_sats": the most that the order and each time
// of 30 more days may ask to approve, "max_sats": the most for all payments together,
// "extensions": how often 30 more days are bought, 2 (on each phone), 1 (on the first only) or 0; 2 without it}
// "away_minutes": how long the page is closed after each order: [30], or [121, 30], where the person is too late
// for the first connection and has the server replaced, and then comes back in time. Without it the page stays open.
// "wait_minutes": how long to wait for an offer that is sold out, 0 without it.
// "api" is http://127.0.0.1:port, which the page reaches through a front of this script, or the public https
// address, which it reaches itself, as a visitor's browser does.
// "balance_file" in place of "invitation_file" and "recovery_file": the recovery code of a balance that is
// there already. It is only read. With "max_first_sats" and "max_sats" 0 every invoice ends the run.
// It pays nothing itself. It writes each invoice to `invoice_file`, prints the amount, and waits for the
// payment. It stops before an approval or an invoice above its limit. Whatever ends it, it deletes the server
// through the page, and its last line, “LAST: …”, says whether there is still one. Without that line, ask the
// provider.
import {existsSync} from 'node:fs';
import {readFile, realpath, rm, writeFile} from 'node:fs/promises';
import {basename, dirname, join} from 'node:path';
import {expect, run} from './provisiond-lab.mjs';
import {journey} from './rental-journey.mjs';

const {api, account, offer, invitation_file, invoice_file, recovery_file, balance_file, max_first_sats, max_step_sats, max_sats, extensions = 2, wait_minutes = 0, away_minutes} = JSON.parse(await readFile(process.argv[2], 'utf8'));
const files = balance_file ? [balance_file, invoice_file] : [invitation_file, invoice_file, recovery_file];
expect(/^(http:\/\/127\.0\.0\.1:\d+|https:\/\/[a-z0-9.-]+(:\d+)?)$/.test(api) && account && [offer].flat().length && [offer].flat().every(id => /^[\w-]+$/.test(id)) && files.every(Boolean) && [max_first_sats, max_step_sats, max_sats].every(most => Number.isSafeInteger(most) && most >= 0) && [0, 1, 2].includes(extensions) && wait_minutes >= 0 && wait_minutes <= 120, 'the settings are not complete');
expect(!away_minutes || [1, 2].includes(away_minutes.length) && away_minutes.every(time => time > 0 && time <= 180), 'the times away are not complete');
expect(!balance_file || !invitation_file && !recovery_file, 'a balance that is there needs no invitation and no new recovery file');
// By what they really are: the invoice file is deleted, and must not be a recovery code under another name.
const real = async file => existsSync(file) ? realpath(file) : join(await realpath(dirname(file)), basename(file));
expect(new Set(await Promise.all(files.map(real))).size === files.length, 'the invitation, the invoice and the recovery code need a file each');
expect(balance_file || !existsSync(recovery_file), 'the recovery file is there already: it may be the only way to an older balance');
console.log(`${run} holds the vault. Keep it until the provider has confirmed that there is no server.`);
let sum = 0;
// BOLT11: the amount stands in the prefix, in parts of a bitcoin. One without an amount is refused.
function satsOf(invoice) {
  const [, amount, unit] = /^ln(?:bcrt|bc)(\d+)([munp]?)1$/.exec(invoice.slice(0, invoice.lastIndexOf('1') + 1)) ?? [];
  // In parts of 10,000 to a sat, the smallest that an invoice can name.
  const parts = Number(amount) * {'': 1e12, m: 1e9, u: 1e6, n: 1e3, p: 1}[unit];
  expect(parts > 0, 'an invoice without a readable amount');
  return Math.ceil(parts / 10_000);
}
await journey({
  api, account, offer, extensions, real: true, patience: {payment: 900, company: 900, setup: 2700, stock: wait_minutes * 60},
  away: away_minutes?.map(time => time * 60),
  balance: balance_file && (async () => (await readFile(balance_file, 'utf8')).trim()),
  invitation: async () => (await readFile(invitation_file, 'utf8')).trim(),
  keep: code => writeFile(recovery_file, code + '\n', {mode: 0o600, flag: 'wx'}),
  limit(sats) {
    expect(sats <= max_step_sats, `stopped before an approval of ${sats} sats, of at most ${max_step_sats}`);
    console.log(`Approving at most ${sats} sats.`);
  },
  async pay(invoice) {
    const sats = satsOf(invoice);
    expect(sum || sats <= max_first_sats, `stopped before the first invoice for ${sats} sats, of at most ${max_first_sats}`);
    expect(sum + sats <= max_sats, `stopped before an invoice for ${sats} sats: the sum would be ${sum + sats} of at most ${max_sats}`);
    sum += sats;
    await rm(invoice_file, {force: true});
    await writeFile(invoice_file, invoice, {mode: 0o600, flag: 'wx'});
    console.log(`PAY ${sats} sats now: the invoice is in the private file. All invoices so far: ${sum} sats.`);
  },
  stop: () => rm(invoice_file, {force: true}),
  words: `
Not proved:
- a relay pass: the relay here is the person's own`,
});
